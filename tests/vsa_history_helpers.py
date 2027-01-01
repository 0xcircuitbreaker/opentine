"""Random histories of a server that wrote VSAs before its refs moved, with the truth.

:func:`simulate` plays pushes against a small model of the 0.44 to 0.99.20 server:
each ref of a push is admitted, which writes its record, and the whole push commits
later or never. The model knows which pushes are behind each record, so
:func:`mistakes` can compare what ``check-vsas`` concludes with what happened. Some
histories go on under a newer server, which writes its records after the commit.
"""

from __future__ import annotations

import heapq
import json
import math
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import count
from random import Random

from opentine.remote._vsa_match import WINDOW, Evidence
from opentine.remote._vsa_records import CONFIRMED, INVALID, UNSUPPORTED, Record

EPOCH = datetime(2026, 1, 1, tzinfo=UTC).timestamp()
TENANTS = ("acme", "beta")
REFS = ("heads/main", "heads/next", "tags/v1")
#: The coord routes moved it without a record until 0.99.20.
TASK = "coord/tasks/t1"
#: Tenant, ref, object, second, policy and key: pushes alike in all six share one file.
File = tuple[str, str, str, int, str, str]
NO_ROW = [
    ("update_ref", "denied", {"error": "PermissionError"}),
    ("update_ref@scoped", "denied", {"requested_tenant": "acme"}),
    ("retag", "denied", {"requested_tenant": "acme"}),
    ("force_update_ref", "denied", {"requested_tenant": "acme"}),
    ("request", "error", {"error": "ValueError", "requested_tenant": "acme"}),
]


@dataclass
class Push:
    tenant: str
    moves: list[tuple[str, str, str | None]]
    txn: bool
    #: The policy that admits this caller, when it is not everyone's.
    policy: str = ""
    files: list[File] = field(default_factory=list)
    begun: float = 0.0
    dead: bool = False
    #: When it was accepted, and when the log says so.
    moved: float | None = None
    logged: float | None = None


@dataclass
class History:
    rows: list[dict[str, str]] = field(default_factory=list)
    pushes: list[Push] = field(default_factory=list)
    files: set[File] = field(default_factory=set)
    refs: dict[tuple[str, str], str] = field(default_factory=dict)
    #: When the check copied the log.
    end: float = float("inf")
    #: The rows that are no longer there.
    missing: range = range(0)
    damaged: set[File] = field(default_factory=set)
    misplaced: set[File] = field(default_factory=set)
    keys: tuple[str, ...] = ("first", "second")


class _Server:
    def __init__(self, rng: Random):
        self.rng, self.history, self.order = rng, History(), count()
        self.queue: list[tuple[float, int, Callable, tuple]] = []
        self.refs = self.history.refs
        self.length = rng.choice((600, 3000, 20000))
        never = self.length * 9
        self.crowded = rng.choice((0.0, 0.1, 0.6))
        self.full = rng.choice((0.0, 0.0, 0.05))  # how often the log cannot be written
        self.coord = rng.random() < 0.15
        self.deadly = rng.choice((0.02, 0.1, 0.4))
        self.upgrade = rng.uniform(0, self.length) if rng.random() < 0.25 else never
        self.new_key = rng.uniform(0, self.length) if rng.random() < 0.3 else never
        self.new_policy = rng.uniform(0, self.length)
        self.objects = [f"run:sha256:{n:064x}" for n in range(1, 4)]
        self.fresh = count(100)

    def later(self, at: float, call: Callable, *more) -> None:
        heapq.heappush(self.queue, (at, next(self.order), call, more))

    def log(self, at: float, tenant: str, action: str, outcome: str, details: dict) -> None:
        when = datetime.fromtimestamp(EPOCH + at, UTC).isoformat()
        self.history.rows.append(
            {"timestamp": when, "action": action, "outcome": outcome, "tenant": tenant,
             "details": json.dumps(details)}
        )  # fmt: skip

    def start(self, at: float, push: Push) -> None:
        rng = self.rng
        push.begun = at
        self.history.pushes.append(push)
        slow = rng.choices((3, 60, 590), (6, 2, 2))[0]
        low = {3: 0.01, 60: 3, 590: 60}[slow]
        took = math.exp(rng.uniform(math.log(low), math.log(slow)))
        steps = sorted([0.0, *(rng.uniform(0, took) for _ in push.moves[1:])])
        fate = rng.choices(("commit", "refuse", "die"), (8, 2, 1))[0]
        stop = rng.randrange(len(push.moves) + 1) if fate != "commit" else len(push.moves)
        for index in range(stop):
            self.later(at + steps[index], self.admit, push, index)
        if fate == "refuse":
            self.later(at + steps[min(stop, len(steps) - 1)] + 0.01, self.refuse, push)
        elif fate == "commit":
            self.later(at + took, self.commit, push)

    def admit(self, at: float, push: Push, index: int) -> None:
        if push.dead:
            return
        ref, oid, _ = push.moves[index]
        policy = push.policy or ("v1" if at < self.new_policy else "v2")
        key = "first" if at < self.new_key else "second"
        push.files.append((push.tenant, ref, oid, int(at), policy, key))
        if at < self.upgrade:
            self.history.files.add(push.files[-1])

    def refuse(self, at: float, push: Push) -> None:
        if push.dead:
            return
        if self.rng.random() < 0.7:
            action, outcome, details = self.rng.choice(NO_ROW)
            if "requested_tenant" in details:
                details = {**details, "requested_tenant": push.tenant}
            self.log(at, push.tenant, action, outcome, details)
        self.again(at, push)

    def again(self, at: float, push: Push) -> None:
        """The client may try the same push once more."""
        if self.rng.random() < 0.6:
            wait = self.rng.choice((0.05, 1, 20, 70, 400, 620, 2000)) * self.rng.uniform(0.5, 1)
            self.later(at + wait, self.retry, push)

    def retry(self, at: float, push: Push) -> None:
        fresh = self.rng.random() < 0.7
        moves = [(ref, oid, self.refs.get((push.tenant, ref)) if fresh else old)
                 for ref, oid, old in push.moves]  # fmt: skip
        caller = self.rng.choice(("", "", "agents"))
        self.start(at, Push(push.tenant, moves, push.txn, caller))

    def commit(self, at: float, push: Push) -> None:
        rng = self.rng
        if push.dead:
            return
        newer = at >= self.upgrade
        accepted = all(self.refs.get((push.tenant, r)) == old for r, _, old in push.moves)
        if accepted:
            push.moved = at
            self.refs.update({(push.tenant, ref): oid for ref, oid, _ in push.moves})
            if rng.random() < self.deadly:  # the server dies here, perhaps with all it was doing
                self.again(at, push)
                return self.crash(at) if rng.random() < 0.5 else None
            if newer:
                self.history.files.update(push.files)
            if rng.random() < self.full:  # the server goes on, and the client gets a 500
                self.log(at + 0.01, push.tenant, "update_ref", "error", {"error": "OSError"})
                return self.again(at, push)
        name, new, old = push.moves[0]
        details: dict = {"expected_old": old, "name": name, "new": new}
        if push.txn:
            details = {"names": [move[0] for move in push.moves], "txn": True, "name": name}
            details |= {"new": new, **({"oids": [m[1] for m in push.moves]} if newer else {})}
        forced = rng.random() < 0.1
        outcome = ("forced" if forced else "ok") if accepted else "conflict"
        # The row's time is taken just after the commit, and rows may overtake each other.
        when = at + rng.uniform(0.0001, 0.05)
        written = when + rng.uniform(0, 0.05)
        self.later(written, self.report, push, outcome, details, when)
        if not accepted or rng.random() < 0.1:
            self.again(written, push)

    def report(self, at: float, push: Push, outcome: str, details: dict, when: float) -> None:
        if not push.dead:
            push.logged = at if outcome != "conflict" else None
            self.log(when, push.tenant, "update_ref", outcome, details)

    def crash(self, at: float) -> None:
        for push in self.history.pushes:
            push.dead = True

    def delete(self, at: float) -> None:
        ref = self.rng.choice(sorted(self.refs)) if self.refs else ("acme", REFS[0])
        if self.refs.pop(ref, None):
            self.log(at, ref[0], "admin_delete_ref", "ok", {"expected_old": None, "name": ref[1]})

    def claim(self, at: float) -> None:
        """A coord route moves its ref; clients then push the object it made as well."""
        ref = ("acme", TASK)
        oid, old = self.rng.choice(self.objects), self.refs.get(ref)
        self.refs[ref] = oid
        if self.rng.random() > self.deadly:
            self.log(
                at, "acme", "update_ref", "ok", {"expected_old": old, "name": TASK, "new": oid}
            )
        wait = self.rng.choice((0.5, 3, 300)) * self.rng.random()
        held = self.rng.choice((old, oid))
        self.later(at + wait, self.start, Push("acme", [(TASK, oid, held)], False))

    def push(self, at: float) -> None:
        rng = self.rng
        tenant = rng.choices(TENANTS, (4, 1))[0]
        moves = []
        for ref in rng.sample(REFS, rng.choices((1, 2, 3), (7, 2, 1))[0]):
            new = f"run:sha256:{next(self.fresh):064x}"
            oid = new if rng.random() < 0.4 else rng.choice(self.objects)
            held = self.refs.get((tenant, ref))
            moves.append((ref, oid, held if rng.random() < 0.9 else rng.choice(self.objects)))
        push = Push(tenant, moves, len(moves) > 1 or rng.random() < 0.3)
        self.start(at, push)
        while rng.random() < self.crowded:  # someone else pushes the same thing
            self.later(at + rng.choice((0.3, 0.3, 30, 300)) * rng.random(), self.retry, push)

    def run(self) -> History:
        rng, history = self.rng, self.history
        for tenant in TENANTS:
            self.log(0, tenant, "read_ref", "ok", {})
        for _ in range(rng.randrange(1, 16)):
            self.later(rng.uniform(0, self.length), self.push)
        for _ in range(rng.randrange(1, 6) if self.coord else 0):
            self.later(rng.uniform(0, self.length), self.claim)
        for when, call in ((self.upgrade, self.crash), (self.new_key, self.crash)):
            self.later(when, call)
        if rng.random() < 0.1:
            self.later(rng.uniform(0, self.length), self.delete)
        # The check runs at some moment; pushes under way then still have a fate.
        end = rng.uniform(0.3, 2) * self.length
        seen = None
        while self.queue:
            at, _, call, more = heapq.heappop(self.queue)
            if at > end and seen is None:
                history.end = end
                self.log(end, TENANTS[0], "read_ref", "ok", {})
                seen = len(history.rows), set(history.files), dict(self.refs)
            call(at, *more)
        if seen:
            rows, history.files, history.refs = seen
            del history.rows[rows:]
        else:
            self.log(end + self.length, TENANTS[0], "read_ref", "ok", {})
        self._lose()
        return history

    def _lose(self) -> None:
        rng, history = self.rng, self.history
        if rng.random() < 0.15 and len(history.rows) > 2:
            first = rng.randrange(len(history.rows) - 1)
            history.missing = range(first, rng.randrange(first + 1, len(history.rows)))
        alike = Counter(file[:3] for file in history.files)  # the ones that matter most
        files = sorted(f for f in history.files if alike[f[:3]] > 1) or sorted(history.files)
        if files and rng.random() < 0.1:
            history.damaged = {rng.choice(files)}
        elif files and rng.random() < 0.1:
            history.misplaced = {rng.choice(files)}
        if rng.random() < 0.3:
            history.keys = ("first",)


def simulate(seed: int) -> History:
    return _Server(Random(seed)).run()


def evidence(history: History) -> dict[File, Record]:
    """Each record, judged on what the command would read of *history*."""
    found = {}
    for file in sorted(history.files):
        tenant, ref, oid, second, policy, key = file
        record = Record(tenant, f"{len(found):064x}.json", digest=f"{len(found):064x}")
        if file in history.damaged:
            record.state, record.digest = INVALID, "f" * 64
        else:
            record.ref, record.oid, record.owner = ref, oid, tenant
            record.stamp, record.policy = int(EPOCH) + second, policy
            record.signed, record.verified = True, key in history.keys
            if file in history.misplaced:
                record.tenant, record.state = "other", INVALID
            elif not record.verified:
                record.state = INVALID
        found[file] = record
    reader, gap = Evidence(list(found.values())), False
    for number, row in enumerate(history.rows):
        if number in history.missing:
            gap = True
            continue
        if gap:
            reader.gap()
            gap = False
        reader.row(row)
    reader.finish(lambda tenant, name: history.refs.get((tenant, name)))
    reader.decide()
    return found


def ordinary(history: History) -> set[File]:
    """Records of accepted, logged pushes with nothing else near that could be theirs.

    Nothing is lost or damaged, the push took at most WINDOW, no request of its tenant failed
    meanwhile or in the record's second, and nothing else ever pushed this object to this ref.
    """
    if history.missing or history.damaged or history.misplaced:
        return set()
    near = Counter((p.tenant, ref, oid) for p in history.pushes for ref, oid, _ in p.moves)
    failed = {
        (row["tenant"], datetime.fromisoformat(row["timestamp"]).timestamp() - EPOCH)
        for row in history.rows
        if row["outcome"] not in ("ok", "forced")
    }
    return {
        file
        for push in history.pushes
        if push.logged and push.logged <= history.end
        for file in push.files[:1]
        if file in history.files
        and file[5] in history.keys
        and near[file[:3]] == 1
        and push.logged - file[3] <= WINDOW
        and file[1] != TASK
        and not any(
            t == push.tenant and file[3] <= at <= max(push.logged, file[3] + 1) for t, at in failed
        )
    }


def traceless(history: History, file: File) -> bool:
    """Whether *file*'s push was accepted and nothing at all is left to show it.

    Neither its move nor the next ones have a row, and together they brought the ref back
    to what the last row left there; the one that did so has no record of its own.
    """
    changes = sorted(
        (push.moved, oid, old, push.logged is not None, push.files)
        for push in history.pushes
        for name, oid, old in push.moves
        if push.moved is not None and (push.tenant, name) == file[:2]
    )
    left, lost = changes[0][2], False  # what the last row left, and whether file's push is since
    for _, oid, _, logged, files in changes:
        if logged:
            if lost:
                return False
            left = oid
        elif file in files:
            lost = True
        elif lost and oid == left and history.files.isdisjoint(files):
            lost = False
    return not lost


def mistakes(history: History) -> tuple[list[str], Counter]:
    """What the check got wrong, and how many records it put in each state."""
    good = {file for push in history.pushes if push.moved is not None for file in push.files}
    lone, found = ordinary(history), evidence(history)
    wrong, seen = [], Counter()
    for file, record in found.items():
        seen[record.state] += 1
        seen["accepted " + record.state] += file in good
        if file in lone:
            seen["ordinary"] += 1
            seen["ordinary confirmed"] += record.state == CONFIRMED
        if record.state == CONFIRMED and file not in good:
            wrong.append(f"false confirmed: {file}")
        if record.state == UNSUPPORTED and file in good:
            if traceless(history, file):
                seen["traceless"] += 1
                continue
            wrong.append(f"false unsupported: {file}")
    return wrong, seen
