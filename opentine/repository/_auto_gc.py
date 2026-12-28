"""``gc.auto``: an inline gc after a ``tine`` command that moved a ref (0.99.13, CRIT-1).

:mod:`._autopack` packs only *cold* loose objects (older than a minute), so a
loop that records a run every few seconds, or a caller that stores objects
through ``Repo.put`` and then moves a ref, can leave tens of thousands of loose
files behind. Like ``git gc --auto``, once a command that updated a ref
finishes, the loose objects are counted (stopping at the threshold) and, when
there are at least ``gc.auto`` of them, a plain gc packs them whatever their
age. Packing never deletes an object that is not in a pack it has published
and read back, so a concurrent writer's fresh objects stay readable.

* the threshold is ``tine config gc.auto N`` (``porcelain.json``), default
  :data:`DEFAULT_LOOSE`; ``gc.auto`` <= 0 turns it off, and a non-integer is refused;
* the gc lock is taken without waiting: if another gc holds it, this one is
  reported as ``skipped: "locked"`` and nothing waits;
* housekeeping never fails the command: any other error is reported as
  ``skipped: "failed"``;
* under ``--json`` the outcome is one ``tine-cli-auto-gc-1`` object on stderr,
  so the command's own stdout document is unchanged.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from opentine._trace import event as trace
from opentine._trace import muted
from opentine.repository._gc_tidy import loose_entries

#: Loose objects that trigger an inline gc (git's ``gc.auto`` default).
DEFAULT_LOOSE = 6700
SCHEMA = "tine-cli-auto-gc-1"
_INTEGER = re.compile(r"[+-]?[0-9]+")
_state: dict[str, set[str] | None] = {"pending": None}


def note(base: Path | str) -> None:
    """Record that a ref of the repository at *base* moved (only while collecting)."""
    pending = _state["pending"]
    if pending is not None:
        pending.add(str(base))


@contextlib.contextmanager
def collecting() -> Iterator[None]:
    """Collect ref-updated repositories for :func:`run_pending` (one CLI invocation)."""
    previous, _state["pending"] = _state["pending"], set()
    try:
        yield
    finally:
        _state["pending"] = previous


def threshold(base: Path) -> int:
    """``gc.auto`` for the repository at *base*: <= 0 is off; unset or malformed is the default."""
    from opentine import _porcelain_config as porcelain

    try:
        value = porcelain.effective(base).get("gc.auto")
    except (OSError, ValueError):
        return DEFAULT_LOOSE
    if isinstance(value, str) and _INTEGER.fullmatch(value.strip()):
        return max(int(value.strip()), 0)  # like git: gc.auto <= 0 turns it off
    return DEFAULT_LOOSE


def check_setting(key: str, value: str) -> str:
    """*value* for config *key*; a ``gc.auto`` that is not an integer is refused."""
    if key != "gc.auto" or _INTEGER.fullmatch(value.strip()):
        return value.strip() if key == "gc.auto" else value
    from opentine.commands.errors import fail

    fail(f"gc.auto must be an integer (0 or less turns it off), got {value!r}", reason="gc-auto")


def loose_count(base: Path, stop: int) -> int:
    """Loose objects under *base*, counting no further than *stop*."""
    count = 0
    for _ in loose_entries(base):
        count += 1
        if count >= stop:
            break
    return count


def maybe_gc(base: Path) -> dict[str, Any] | None:
    """Pack *base*'s loose objects if ``gc.auto`` is reached; the report, else ``None``."""
    limit = threshold(base)
    if limit <= 0:
        return None
    try:
        loose = loose_count(base, limit)
    except (OSError, ValueError):  # gone meanwhile (a command's temporary repository)
        return None
    if loose < limit:
        return None
    report: dict[str, Any] = {"repo": str(base), "threshold": limit, "loose": loose, "ran": False}
    try:
        from opentine.repository import Repo
        from opentine.repository._autopack import level_kwargs

        repo = Repo(base)
        if getattr(repo, "_storage_codec", None) is None:
            return {**report, "skipped": "storage-version"}  # never upgraded silently
        from opentine.repository._autopack_format import adopt_current_format
        from opentine.repository._gc import gc

        adopt_current_format(repo)
        with muted("gc"):  # run_pending reports this gc once, as auto: true
            result = gc(repo, keep_transfer_packs=True, **level_kwargs(repo))
    except ValueError as exc:  # gc_lock never waits: a busy gc is a skip, not a failure
        locked = "another tine gc is running" in str(exc)
        return {**report, "skipped": "locked" if locked else "failed"}
    except Exception:  # noqa: BLE001 - housekeeping never fails the command
        return {**report, "skipped": "failed"}
    return {
        **report,
        "ran": True,
        "packed": result.packed,
        "disk_before": result.disk_before,
        "disk_after": result.disk_after,
    }


def run_pending() -> list[dict[str, Any]]:
    """Run :func:`maybe_gc` for every repository noted so far; the reports that ran or skipped."""
    pending = _state["pending"] or set()
    reports = [found for base in sorted(pending) if (found := maybe_gc(Path(base)))]
    for found in reports:
        trace(
            "gc",
            auto=True,
            **{k: found[k] for k in ("repo", "ran", "packed", "skipped") if k in found},
        )
    pending.clear()
    return reports


__all__ = [
    "DEFAULT_LOOSE",
    "SCHEMA",
    "check_setting",
    "collecting",
    "maybe_gc",
    "note",
    "run_pending",
    "threshold",
]
