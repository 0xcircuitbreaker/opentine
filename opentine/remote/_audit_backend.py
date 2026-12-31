"""Keyed audit-log operations mixed into the SQLite metadata backend."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import AbstractContextManager
from pathlib import Path
from typing import TYPE_CHECKING

from opentine.remote._audit import (
    FIELDS,
    GENESIS,
    SERVER_TENANT,
    audit_file_lock,
    chain,
    read_anchor,
    write_anchor,
)
from opentine.remote._audit_tlog import publish
from opentine.remote.interfaces import AuditEvent

_LAST_ROW = (
    "SELECT " + ",".join(FIELDS) + ",prev_hash,row_hash FROM audit ORDER BY sequence DESC LIMIT 1"
)


def _row(record) -> dict[str, str]:
    return dict(zip(FIELDS, record))


class SQLiteAuditMixin:
    # Set by SQLiteBackend, which this is mixed into.
    _anchor_path: Path
    _audit_key: bytes
    _audit_lock: threading.Lock
    _audit_lock_path: Path
    _verify_lock: threading.Lock
    _verified_point: tuple[int, str, float] | None
    if TYPE_CHECKING:

        def _connect(self) -> AbstractContextManager[sqlite3.Connection]: ...

        @staticmethod
        def validate_tenant(tenant: str) -> str: ...

    def append(self, event: AuditEvent) -> None:
        row = {
            "action": event.action,
            "actor": event.actor,
            "details": json.dumps(event.details, sort_keys=True, separators=(",", ":")),
            "event_id": event.event_id,
            "outcome": event.outcome,
            "tenant": event.tenant
            if event.tenant == SERVER_TENANT
            else self.validate_tenant(event.tenant),
            "timestamp": event.timestamp,
        }
        with self._audit_lock, audit_file_lock(self._audit_lock_path):
            with self._connect() as database:
                database.execute("BEGIN IMMEDIATE")
                last = database.execute(_LAST_ROW).fetchone()
                previous = last[-1] if last else GENESIS
                if last and chain(last[-2], _row(last), self._audit_key) != previous:
                    raise RuntimeError("audit chain tail failed authentication")
                anchored = read_anchor(self._anchor_path, self._audit_key)
                if anchored != previous:
                    verified_heal = (
                        last
                        and anchored == last[-2]
                        and chain(anchored, _row(last), self._audit_key) == previous
                    )
                    if verified_heal:
                        write_anchor(self._anchor_path, previous, self._audit_key)
                    else:
                        raise RuntimeError("audit chain does not match its authenticated anchor")
                columns = ",".join(FIELDS)
                placeholders = ",".join("?" * (len(FIELDS) + 2))
                current = chain(previous, row, self._audit_key)
                database.execute(
                    f"INSERT INTO audit({columns},prev_hash,row_hash) VALUES({placeholders})",
                    [row[field] for field in FIELDS] + [previous, current],
                )
            # The row is durable before the external checkpoint advances. Startup can
            # safely heal the single committed row if this write is interrupted.
            write_anchor(self._anchor_path, current, self._audit_key)
            publish(self, row, current)  # 0.44 X33: the publicly verifiable copy

    def tenant_was_served(self, tenant: str) -> bool:
        """Whether an authorized request for *tenant* was ever audited."""
        with self._connect() as database:
            return database.execute(
                "SELECT 1 FROM audit WHERE tenant=? AND outcome IN ('ok','forced','conflict')"
                " LIMIT 1", (tenant,)).fetchone() is not None  # fmt: skip

    def audit_head(self) -> str:
        with self._connect() as database:
            last = database.execute(_LAST_ROW).fetchone()
        return last[-1] if last else GENESIS

    def audit_warnings(self) -> list[str]:
        with self._connect() as database:
            migrated = database.execute(
                "SELECT 1 FROM audit WHERE action='audit_migration' AND outcome='warning' LIMIT 1"
            ).fetchone()
        return ["legacy audit rows were migrated without authenticity"] if migrated else []

    def _verified_head_from(self, database) -> tuple[bool, str]:
        previous = GENESIS
        rows = database.execute(
            "SELECT " + ",".join(FIELDS) + ",prev_hash,row_hash FROM audit ORDER BY sequence"
        )
        for record in rows:
            row = dict(zip(FIELDS, record))
            if record[-2] != previous or chain(previous, row, self._audit_key) != record[-1]:
                return False, previous
            previous = record[-1]
        return True, previous

    def _verified_head(self) -> tuple[bool, str]:
        with self._connect() as database:
            return self._verified_head_from(database)

    def audit_status(self, *, expected_head: str | None = None) -> str:
        for _ in range(2):
            try:
                before = read_anchor(self._anchor_path, self._audit_key)
            except RuntimeError:
                return "invalid"
            valid, head = self._verified_head()
            try:
                after = read_anchor(self._anchor_path, self._audit_key)
            except RuntimeError:
                return "invalid"
            if not valid:
                return "invalid"
            if before == after == head:
                return self._status_for(head, expected_head)
        with self._audit_lock, audit_file_lock(self._audit_lock_path):
            return self._audit_status(expected_head=expected_head)

    def _status_for(self, head: str, expected_head: str | None) -> str:
        if expected_head is not None and head != expected_head:
            return "invalid"
        return "legacy-unverified" if self.audit_warnings() else "verified"

    def _audit_status(self, *, expected_head: str | None = None) -> str:
        valid, head = self._verified_head()
        try:
            anchored = read_anchor(self._anchor_path, self._audit_key)
        except RuntimeError:
            return "invalid"
        if not valid or anchored != head:
            return "invalid"
        return self._status_for(head, expected_head)

    #: A full chain walk at most this often per process for ``audit_status_bounded``;
    #: in between, rows appended since the last verified point are authenticated.
    full_verify_interval = 300.0

    def _verify_rows(self, database, after: int, previous: str) -> tuple[bool, int, str]:
        rows = database.execute(
            "SELECT sequence," + ",".join(FIELDS) + ",prev_hash,row_hash FROM audit "
            "WHERE sequence>? ORDER BY sequence",
            (after,),
        )
        for record in rows:
            row = dict(zip(FIELDS, record[1:]))
            if record[-2] != previous or chain(previous, row, self._audit_key) != record[-1]:
                return False, after, previous
            after, previous = record[0], record[-1]
        return True, after, previous

    def audit_status_bounded(self, *, clock=time.monotonic) -> str:
        """The chain status at bounded cost, for a request any tenant admin can make.

        A full walk is O(rows) for the whole server; it runs at most once per
        ``full_verify_interval``, lock-free, and every call then authenticates the
        rows appended since the last verified point -- under the append lock, up to
        the authenticated anchor -- so the newest rows are always checked.
        """
        with self._verify_lock:
            now = clock()
            point = self._verified_point
            if point is None or now - point[2] >= self.full_verify_interval:
                with self._connect() as database:
                    valid, sequence, head = self._verify_rows(database, 0, GENESIS)
                if not valid:
                    self._verified_point = None
                    return "invalid"
                point = (sequence, head, now)
            with self._audit_lock, audit_file_lock(self._audit_lock_path):
                with self._connect() as database:
                    valid, sequence, head = self._verify_rows(database, point[0], point[1])
                try:
                    anchored = read_anchor(self._anchor_path, self._audit_key)
                except RuntimeError:
                    anchored = None
            if not valid or anchored != head:
                self._verified_point = None
                return "invalid"
            self._verified_point = (sequence, head, point[2])
            return self._status_for(head, None)

    def verify_audit_chain(self, *, expected_head: str | None = None) -> bool:
        return self.audit_status(expected_head=expected_head) == "verified"
