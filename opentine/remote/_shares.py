"""Share tokens (0.46, ``caps.share``): scoped, expiring, revocable read access to one run.

A share token is ``tine_share_`` plus 32 random bytes in base64url. The server
keeps only its SHA-256 (a stolen ``shares.json`` grants nothing), the tenant, the
run it is bound to, the scope (``read``), who made it, when it expires and
whether it was revoked. A token that is unknown, expired, revoked or asked for an
object outside its run resolves to ``None``: every such case is the same 404 to
the caller, so a share route is never an oracle for which oids or runs exist.

Tokens are not signed and the server never signs as a user: a share grants read
access to bytes the browser re-verifies against the run's own signatures.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from collections import Counter
from pathlib import Path
from typing import Any

from opentine._canon import atomic_write_text
from opentine.kernel import parse_oid
from opentine.remote._state_file import StateFile

PREFIX = "tine_share_"
SCOPES = ("read",)
MAX_TTL = 90 * 24 * 60 * 60
DEFAULT_TTL = 7 * 24 * 60 * 60
MAX_SHARES_PER_TENANT = 1000
MAX_ENDED_PER_TENANT = 100  # revoked or expired shares still listed, newest first
_TOKEN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def well_formed(token: str) -> bool:
    body = token[len(PREFIX) :] if token.startswith(PREFIX) else ""
    return len(body) == 43 and set(body) <= _TOKEN_CHARS


def public(record: dict[str, Any], now: float) -> dict[str, Any]:
    """A share as listed: never the token or its digest."""
    state = "revoked" if record["revoked"] else "expired" if record["expires"] <= now else "active"
    keys = ("id", "run", "scope", "created_by", "created", "expires")
    return {**{key: record[key] for key in keys}, "state": state}


def _shape(data: Any) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """The records, and the same ones by digest."""
    data = [] if data is None else data
    if not isinstance(data, list):
        raise ValueError("share store is corrupt")
    return data, {record["digest"]: record for record in data}


def _save(path: Path, text: str) -> None:
    # ensure_ascii JSON: the same bytes as the encoded text on every platform.
    atomic_write_text(path, text, mode=0o600, newline="")


def _kept(records: list[dict[str, Any]], now: float) -> list[dict[str, Any]]:
    """Every live share, and of each tenant's ended ones the newest until the longest TTL."""
    ended: Counter[str] = Counter()
    kept = []
    for record in reversed(records):  # stored oldest first
        if record["revoked"] or record["expires"] <= now:
            ended[record["tenant"]] += 1
            aged = record["expires"] + MAX_TTL <= now
            if aged or ended[record["tenant"]] > MAX_ENDED_PER_TENANT:
                continue
        kept.append(record)
    return kept[::-1]


class ShareStore:
    """Share records for every tenant, in one ``0600`` JSON file under the server state."""

    def __init__(self, path: str | Path, *, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        self._file = StateFile(self.path, _shape, _save)

    def create(
        self, tenant: str, run: str, subject: str, *, ttl: int = DEFAULT_TTL, scope: str = "read"
    ) -> tuple[str, dict[str, Any]]:
        if parse_oid(run)[0] != "run":
            raise ValueError("a share is bound to a run oid")
        if scope not in SCOPES:
            raise ValueError("unknown share scope")
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not 60 <= ttl <= MAX_TTL:
            raise ValueError(f"ttl must be 60..{MAX_TTL} seconds")
        token = PREFIX + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
        now = int(self.clock())
        record = {
            "id": secrets.token_hex(8),
            "digest": _digest(token),
            "tenant": tenant,
            "run": run,
            "scope": scope,
            "created_by": subject,
            "created": now,
            "expires": now + ttl,
            "revoked": False,
        }
        with self._file.lock:
            records = _shape(self._file.fresh())[0]
            live = [r for r in records if r["tenant"] == tenant and not r["revoked"]]
            if len([r for r in live if r["expires"] > now]) >= MAX_SHARES_PER_TENANT:
                raise ValueError("too many active shares in this tenant")
            self._file.write([*_kept(records, now), record])
        return token, public(record, now)

    def list(self, tenant: str, run: str | None = None) -> list[dict[str, Any]]:
        now = self.clock()
        records, _ = self._file.read()
        rows = [r for r in records if r["tenant"] == tenant and (run is None or r["run"] == run)]
        return [public(r, now) for r in sorted(rows, key=lambda r: (r["created"], r["id"]))]

    def revoke(self, tenant: str, share_id: str) -> dict[str, Any]:
        with self._file.lock:
            records = _shape(self._file.fresh())[0]
            for record in records:
                if record["tenant"] == tenant and record["id"] == share_id:
                    record["revoked"] = True
                    self._file.write(records)
                    return public(record, self.clock())
        raise KeyError(share_id)

    def resolve(self, token: str) -> dict[str, Any] | None:
        """The live record *token* names, or ``None`` (unknown, expired, revoked)."""
        if not well_formed(token):
            return None
        found = self._file.read()[1].get(_digest(token))  # by digest: nothing to time
        if found is None or found["revoked"] or found["expires"] <= self.clock():
            return None
        return found


__all__ = ["DEFAULT_TTL", "MAX_TTL", "PREFIX", "SCOPES", "ShareStore", "public", "well_formed"]
