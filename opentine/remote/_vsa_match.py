"""Which admission VSAs the audit log stands behind.

A server before 0.99.22 wrote a VSA when it admitted a ref move, then tried the move,
then wrote the audit row. The VSA does not name its request, so two rules decide, and
all else is ``undetermined``:

* ``confirmed``: the log has an accepted move of the record's tenant, ref and object at
  most ``WINDOW`` after it, and in the ten minutes before that move no other record is
  known for them. Nothing else may speak against it either: no failed push of the three,
  no failed request between record and move (its row names no ref), no file that could
  hide another record. A ``coord/`` record is never confirmed.
* ``unsupported``: the ref never held the object in the ten minutes after the record.
  The log must prove that: each move must start from what the move before it left, and
  the last one must have left what the ref holds now. A server that died between a move
  and its row breaks that chain.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from opentine import _json_shallow
from opentine.remote._ref_policy import FORCE, PROMOTE, RETAG
from opentine.remote._token_scope import SUFFIX
from opentine.remote._vsa_records import CONFIRMED, UNDETERMINED, UNSUPPORTED, Record

#: Seconds from a record to the row of its move. The server wrote the record just before
#: the move, so one push needs no more; a server that died in between and was started
#: without ``--vsa-dir`` needs longer before it accepts the retry.
WINDOW = 5
#: A slow push may move the ref much later, so one this old may be behind a move: ten
#: minutes, and a second because a record has whole seconds only.
AROUND = 601

_SEVERAL = "an accepted move is near, but another push may be behind it"
_DAMAGED = "a damaged or stray file may be the record that settles it"
_TXN = "a transaction moved this ref, but the log does not say to which object"
_FROM = "a transaction moved this ref, and the log does not say what it held before"
_UNLOGGED = "the log has no row for a move of this ref"
_RETURNED = "another push may have undone a move of this ref that the log has no row for"
_HELD = "the ref held this object, but the log does not show that this push moved it"
_FAILED = "the server failed near it, perhaps after the move and before its log entry"
_COORD = "a server before 0.99.20 moved refs under coord/ without leaving a record"
_GAP = "the log has missing entries"
_LEGACY = "it is from before the log was authenticated"
#: The actions a refused ref move is logged under (``_ref_txn.check_move``).
_WRITES = frozenset({"update_ref", "request", PROMOTE, RETAG, FORCE})
#: The errors of a push that failed before its move (``RemoteApp``).
_BEFORE = ("KeyError", "ValueError")

#: Tenant, ref and object; None for any object.
Key = tuple[str, str, str | None]


@dataclass(frozen=True, slots=True)
class _Held:
    """What a ref held from one row to the next, or why the log does not prove it."""

    oid: str | None
    why: str = ""
    low: float = float("-inf")
    high: float = float("inf")


def _count(times: list, low: float, high: float) -> int:
    return bisect_right(times, high) - bisect_left(times, low)


class Evidence:
    """What the log says about some records: an ``_audit_read.Reader``."""

    def __init__(self, records: list[Record]):
        self.found = records
        self.records = [record for record in records if not record.state]
        whole = {record.digest for record in self.records}
        # A record that is invalid may still be the one of the accepted push.
        known = {(r.owner, r.ref, r.oid, r.digest): r.stamp for r in records if r.ref}
        self.stamps: dict[Key, list[int]] = defaultdict(list)
        for (owner, ref, oid, _), stamp in known.items():
            self.stamps[owner, ref, oid].append(stamp)
            self.stamps[owner, ref, None].append(stamp)
        for stamps in self.stamps.values():
            stamps.sort()
        damaged = [r for r in records if r.damaged and r.digest not in whole]
        #: The tenants whose record may be hidden; "" is a file that may be any tenant's.
        self.damaged = {r.tenant for r in damaged} | {r.owner for r in damaged if r.owner}
        self._reset(_Held(None))

    def _reset(self, first: _Held) -> None:
        self.start: float | None = None
        self.end = float("-inf")
        self.tenants: set[str] = set()
        #: The times of the moves near a record, and of those that lost.
        self.moves: dict[Key, list[float]] = defaultdict(list)
        self.conflicts: dict[Key, list[float]] = defaultdict(list)
        self.refusals: dict[str, list[float]] = defaultdict(list)
        self.failures: dict[str, list[float]] = defaultdict(list)
        #: What each ref holds so far, what a ref not seen yet does, and the past.
        self.held: dict[tuple[str, str], _Held] = {}
        self.first = first
        self.past: dict[tuple[str, str], list[_Held]] = defaultdict(list)

    def gap(self) -> None:
        self.first = _Held(None, _GAP)
        self.held = {ref: _Held(None, _GAP, held.low) for ref, held in self.held.items()}

    def row(self, row: dict[str, str]) -> None:
        at = datetime.fromisoformat(row["timestamp"]).timestamp()
        action, outcome, tenant = row["action"], row["outcome"], row["tenant"]
        if action == "audit_migration" and outcome == "warning":
            self._reset(_Held(None, _LEGACY))  # every row before this one is unauthenticated
        self.start = at if self.start is None else min(at, self.start)
        self.end = max(at, self.end)
        self.tenants.add(tenant)
        if action == "admin_delete_ref" and outcome == "ok":
            details = _json_shallow.loads(row["details"])
            old = details.get("expected_old")
            self._follow((tenant, details["name"]), _Held(old, "" if old else _UNLOGGED), None)
        if action.removesuffix(SUFFIX) not in _WRITES:
            return
        details = _json_shallow.loads(row["details"])
        committed = action == "update_ref" and outcome in ("ok", "forced")
        # A conflict without an object, such as an import's, does not say what it was.
        if committed or (action == "update_ref" and outcome == "conflict" and "new" in details):
            self._moves(at, tenant, committed, details)
        else:
            for where in {tenant, str(details.get("requested_tenant", tenant))}:
                self.refusals[where].append(at)
                if outcome == "error" and details.get("error") not in _BEFORE:
                    self.failures[where].append(at)

    def _moves(self, at: float, tenant: str, committed: bool, details: dict) -> None:
        names: list[Any] = details["names"] if details.get("txn") else [details.get("name")]
        # Before 0.99.23 a transaction row gave the object of its first ref only.
        oids: list[Any] = details.get("oids") or [details.get("new")] + [None] * (len(names) - 1)
        known = "expected_old" in details
        old = _Held(details["expected_old"]) if known else _Held(None, _FROM)
        for name, oid in zip(names, oids, strict=True):
            key = (tenant, name, oid)
            if oid is None and not committed:
                self.refusals[tenant].append(at)
            elif _count(self.stamps.get(key, []), at - AROUND, at + AROUND):
                (self.moves if committed else self.conflicts)[key].append(at)
            if committed:
                self._follow((tenant, name), old, oid, "" if oid else _TXN)

    def _follow(self, ref: tuple[str, str], old: _Held, new: str | None, why: str = "") -> None:
        """The ref held *old* until the latest row, and *new* from there."""
        stamps = self.stamps.get((*ref, None))
        if stamps is None:
            return
        held = self.held.get(ref, self.first)
        broken = held.why or old.why or ("" if held.oid == old.oid else _UNLOGGED)
        if _count(stamps, held.low - AROUND, self.end):
            self.past[ref].append(_Held(held.oid, broken, held.low, self.end))
        self.held[ref] = _Held(new, why, self.end)

    def finish(self, ref: Callable[[str, str], str | None]) -> None:
        self.end, end = float("inf"), self.end
        for tenant, name, oid in self.stamps:
            if oid is None:
                self._follow((tenant, name), _Held(ref(tenant, name)), None)
        self.end = end
        for found in (self.refusals, self.failures, self.moves, self.conflicts):
            for times in found.values():
                times.sort()

    def decide(self) -> None:
        """Set ``state`` and ``reason`` on every record that has none."""
        highs = {ref: [held.high for held in past] for ref, past in self.past.items()}
        for record in self.records:
            if record.ref.startswith("coord/"):  # no row says which server wrote it
                record.state, record.reason = UNDETERMINED, _COORD
                continue
            moves = self.moves.get((record.owner, record.ref, record.oid), [])
            first = bisect_left(moves, record.stamp)
            near = moves[first : bisect_right(moves, record.stamp + AROUND)]
            if any(self._only(record, at) for at in near if at <= record.stamp + WINDOW):
                record.state, record.reason = self._supported(record)
                continue
            past = self.past[record.owner, record.ref]
            begin = bisect_left(highs.get((record.owner, record.ref), []), record.stamp)
            doubt = _SEVERAL if near else self._doubt(record, past[begin:])
            record.state = UNDETERMINED if doubt else UNSUPPORTED
            record.reason = doubt or "the log covers this time and shows no such accepted move"

    def _only(self, record: Record, at: float) -> bool:
        """Whether *record* is the only thing known that can be behind the move at *at*."""
        key = (record.owner, record.ref, record.oid)
        # A move earlier in the record's own second may be older than the record.
        until = max(at, record.stamp + 1)
        return (
            _count(self.stamps[key], at - AROUND, at) == 1
            and not _count(self.conflicts.get(key, []), at - AROUND, at + AROUND)
            and not _count(self.refusals.get(record.owner, []), record.stamp, until)
        )

    def _supported(self, record: Record) -> tuple[str, str]:
        if not record.signed:
            return UNDETERMINED, "it is unsigned, so anyone could have written it"
        if not record.verified:
            return UNDETERMINED, "no key was given to check its signature"
        if self._hidden(record):
            return UNDETERMINED, _DAMAGED
        return CONFIRMED, ""

    def _hidden(self, record: Record) -> bool:
        return bool(self.damaged & {record.tenant, ""})

    def _doubt(self, record: Record, past: Iterable[_Held]) -> str:
        """Why the log does not rule out that *record*'s push was accepted, if so."""
        if self.start is None or record.owner not in self.tenants:
            return "the log has no entry for this tenant"
        if record.stamp < self.start:
            return _LEGACY if self.first.why == _LEGACY else "it is older than the log"
        for held in past:
            if held.low > record.stamp + AROUND:
                break
            if held.why:
                return held.why
            if held.oid == record.oid:
                return _HELD
            # Two moves without a row, there and back, show only in the second's record. It
            # may share its file with the push that held.low logged, so that one counts too.
            back = self.stamps.get((record.owner, record.ref, held.oid), []) if held.oid else []
            if _count(back, max(held.low, record.stamp) - AROUND, held.high):
                return _RETURNED
        if _count(self.failures.get(record.owner, []), record.stamp, record.stamp + AROUND):
            return _FAILED
        if record.stamp + AROUND > self.end:
            return "the log ends less than ten minutes after it"
        return _DAMAGED if self._hidden(record) else ""
