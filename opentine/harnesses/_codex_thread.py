"""What a Codex thread had spent before this process, and how its turns are counted.

``codex exec --json`` reports usage once per turn. Up to 0.177 that figure is
the thread's running total; from 0.178.0 it is the turn's own. In both, the
first turn of a resumed thread includes everything the thread spent before. No
event says which version is running or what came before, but Codex's own session
file names both: ``$CODEX_HOME/sessions/**/rollout-*-<thread id>.jsonl``.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from opentine.trace._codex_meter import ZERO, Counts, counts
from opentine.trace._transcript_common import records

_THREAD = re.compile(r"[0-9A-Za-z-]{8,64}")
_VERSION = re.compile(r"(\d+)\.(\d+)\.\d+")
PER_TURN = (0, 178)
#: The unpriced usage field of a turn whose count is not certain: a re-pricing then
#: reports the step as ``partial`` and names the field, never as a complete price.
UNCONFIRMED = "unconfirmed_usage"


@dataclass(frozen=True)
class Thread:
    """What the session file says: the CLI that created the thread, its last total."""

    version: str = ""
    spent: Counts | None = None


def per_turn(version: str) -> bool | None:
    """Whether this version reports each turn alone; ``None`` when it cannot be told."""
    found = _VERSION.match(version)
    number = tuple(map(int, found.groups())) if found else (0, 0)
    return None if number == (0, 0) else number >= PER_TURN


def find(home: Path, thread_id: str) -> Thread | None:
    """The session file of *thread_id* under *home*, read for its totals, if there is one."""
    if not _THREAD.fullmatch(thread_id):
        return None
    try:
        path = next((home / "sessions").rglob(f"rollout-*-{thread_id}.jsonl"), None)
        if path is None or path.is_symlink() or not path.is_file():
            return None
        version, spent = "", None
        for record in records(path):
            payload = record.get("payload")
            payload = payload if isinstance(payload, dict) else {}
            if record.get("type") == "session_meta":
                version = version or str(payload.get("cli_version") or "")
            elif payload.get("type") == "token_count":
                info = payload.get("info")
                total = info.get("total_token_usage") if isinstance(info, dict) else None
                spent = counts(total) if isinstance(total, dict) else spent
        return Thread(version, spent)
    except (OSError, ValueError):
        return None


class TurnCounter:
    """Each turn's own usage from the figures Codex reports, and whether it is certain."""

    def __init__(
        self, resumed: bool = False, look: Callable[[str], Thread | None] | None = None
    ) -> None:
        self.resumed, self.look = resumed, look
        self.before = ZERO
        self.reported: Counts | None = None
        self.each: bool | None = None

    def start(self, thread_id: str) -> None:
        thread = (self.look(thread_id) if self.look else None) or Thread()
        self.each = per_turn(thread.version)
        if thread.spent and any(thread.spent):
            self.resumed, self.before = False, thread.spent
            # The file names the CLI that created the thread: an older one may not run now.
            self.each = self.each or None

    def turn(self, now: Counts) -> tuple[Counts, bool]:
        """``(usage, certain)`` of the turn that reported *now*."""
        first, last = self.reported is None, self.reported or self.before
        rose = all(a >= b for a, b in zip(now, last, strict=True))
        if not first and not rose and self.each is None:
            self.each = True  # a running total never falls
        self.reported = now
        if first:
            return (_less(now, last) if rose else now), not self.resumed
        if self.each:
            return now, True
        return tuple(max(a - b, 0) for a, b in zip(now, last, strict=True)), self.each is False


def _less(one: Counts, other: Counts) -> Counts:
    return tuple(a - b for a, b in zip(one, other, strict=True))


__all__ = ["UNCONFIRMED", "Thread", "TurnCounter", "find", "per_turn"]
