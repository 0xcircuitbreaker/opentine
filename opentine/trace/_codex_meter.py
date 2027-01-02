"""What a Codex rollout's counters say was bought, each response once.

Two records carry usage. ``token_count`` gives the thread's running total and
the last call's own figure. Newer versions also write a ``token_usage_record``
for every response, compaction included, just before the total moves; a
compaction's tokens may never reach the total. So a record is a call, and a
rise of the total is a call only for the part no record explained.

The difference of totals is used, not the last-call figure: a response that
ended early adds to the total and leaves the last-call figure as it was. A total
whose token fields are all zero marks a full context window: no call was made,
and the next total counts from zero.
"""

from __future__ import annotations

from typing import Any

from opentine.trace._transcript_usage import count, inclusive_usage

FIELDS = (
    "input_tokens",
    "cached_input_tokens",
    "cache_write_input_tokens",
    "output_tokens",
    "reasoning_output_tokens",
)
#: Records waiting for the total that includes them; older ones never will be.
MAX_WAITING = 64
Counts = tuple[int, ...]
ZERO: Counts = (0,) * len(FIELDS)


def counts(raw: Any) -> Counts:
    raw = raw if isinstance(raw, dict) else {}
    return tuple(count(raw.get(name)) or 0 for name in FIELDS)


def buckets(used: Counts) -> dict[str, int]:
    """OpenAI-convention counts as exclusive buckets."""
    given, cached, written, output, reasoning = used
    return inclusive_usage(given, cached, output, reasoning, written)


def _less(one: Counts, other: Counts) -> Counts:
    return tuple(a - b for a, b in zip(one, other, strict=True))


def _holds(one: Counts, other: Counts) -> bool:
    return all(a >= b for a, b in zip(one, other, strict=True))


class Meter:
    def __init__(self) -> None:
        self.total: Counts | None = None
        self.last = ZERO
        self.waiting: list[Counts] = []
        self.responses: set[str] = set()
        self.unseen = False  # the first total held usage this file does not show

    def record(self, response: str, usage: Any) -> Counts | None:
        """The usage of a per-response record, or ``None`` when it buys nothing new."""
        used = counts(usage)
        if used == ZERO or response and response in self.responses:
            return None
        self.responses.add(response)
        self.waiting = [*self.waiting[1 - MAX_WAITING :], used]
        return used

    def totals(self, last: Any, total: Any) -> tuple[list[Counts], bool]:
        """``(calls, moved)``: calls no record covered, and whether the total rose."""
        now, latest = counts(total), counts(last)
        before, stale = self.total, latest == self.last
        self.total, self.last = now, latest
        if now == ZERO:
            self.waiting = []
            return [], False
        if before is None:
            self.unseen = latest != ZERO and now != latest and not self._covered(now)
            rise = latest if self.unseen else now
        elif not _holds(now, before):  # the counter restarted
            rise = latest if _holds(now, latest) and latest != ZERO else now
        else:
            rise = _less(now, before)
        if rise == ZERO:
            return [], False
        left = self._explain(rise)
        if left == ZERO:
            return [], True
        if left == rise and latest not in (ZERO, rise) and not stale and _holds(rise, latest):
            return [_less(rise, latest), latest], True  # an unreported call, then this one
        return [left], True

    def _covered(self, rise: Counts) -> bool:
        return bool(self.waiting) and self._sum() == rise

    def _sum(self) -> Counts:
        return tuple(map(sum, zip(*self.waiting, strict=True)))

    def _explain(self, rise: Counts) -> Counts:
        """What is left of *rise* once the records it includes are taken out."""
        if rise in self.waiting:
            self.waiting.remove(rise)
            return ZERO
        if self._covered(rise):
            self.waiting = []
            return ZERO
        for used in reversed(self.waiting[:]):
            if _holds(rise, used):
                self.waiting.remove(used)
                rise = _less(rise, used)
        return rise


__all__ = ["FIELDS", "Meter", "ZERO", "buckets", "counts"]
