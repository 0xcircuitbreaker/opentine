"""One alias table: every spelling of a command, which one is canonical, and why.

The CLI layout proposal moved commands into groups in batches (0.85 to 0.99.10);
the deprecated old spellings were removed in 0.99.16 (``removed.REMOVED``,
docs/DEPRECATION.md §5.3). This table says, for every command still reachable
by more than one argv prefix, which spelling is **canonical** and which are
**aliases**, with the release an alias appeared in (``since``) and whether it is
``permanent`` (never removed: hooks, CI and IDEs call it).

The rows are derived from ``registry.GROUPS`` (a group word that stands for an
old verb's argv prefix) plus the canonical choices below, so a group move is one
edit to ``GROUPS`` and, when the new spelling becomes canonical, to
``TOP_LEVEL``. ``tine help --json`` publishes the table; the must-resolve test
(tests/test_cli_alias_table.py) checks every row parses to one handler.
"""

from __future__ import annotations

from typing import NamedTuple

from opentine.commands.permanent_argv import PERMANENT_ARGV
from opentine.commands.registry import EXPORT_WORDS, GROUPS, PLUMBING
from opentine.commands.removed import REMOVED, REMOVED_IN


class Alias(NamedTuple):
    """``old`` argv prefix reaches the same handler as ``new`` (the canonical one)."""

    old: tuple[str, ...]
    new: tuple[str, ...]
    since: str
    permanent: bool = False


# Verbs whose top-level spelling stays canonical when a group also names them:
# the porcelain (proposal §1), the top-level commands outside it, and verbs whose
# group home is not decided yet.
TOP_LEVEL: frozenset[str] = frozenset({
    "init", "run", "record", "import", "log", "show", "diff", "search", "query", "fork",
    "resume", "replay", "rewind", "merge", "undo", "push", "pull", "fetch", "clone",
    "remote", "verify", "sign", "blame", "cost", "eval", "project", "lineage",
    "enable", "disable", "doctor", "open", "help",
    "ls", "hook", "code-graph", "stats", "promote", "fleet", "budget",
    "dataset", "policy", "stop", "fan-out", "migrate", "serve", "harnesses", "git",
})  # fmt: skip

# Release in which a group's spellings appeared.
_SINCE: dict[str, str] = {
    "key": "0.85",
    "plugins": "0.85",
    "pricing": "0.85",
    "hub": "0.99.10",
    **dict.fromkeys(("eval", "study", "safety"), "0.99.10"),
}
_DEFAULT_SINCE = "0.16"

# Non-deprecated group spellings batch 3 added (their rows date from 0.99.10).
ADDED: frozenset[tuple[str, ...]] = frozenset({
    ("repo", "tag"), ("repo", "cherry-pick"), ("trust", "custody"), ("agent", "why"),
    ("key", "generate"),
    # CLI layout batch 5: low-level ``repo-*`` verbs as hidden ``tine repo`` members.
    *(("repo", v) for v in PLUMBING),
})  # fmt: skip

# Group spellings preferred as canonical over the first one ``GROUPS`` lists.
PREFERRED: tuple[tuple[str, ...], ...] = (
    ("share", "link"), ("key", "generate"), ("eval", "score"),
)  # fmt: skip


def _canonical_spellings() -> dict[tuple[str, ...], list[tuple[str, ...]]]:
    """Old-verb argv prefix -> every group spelling of it, in ``GROUPS`` order."""
    spellings: dict[tuple[str, ...], list[tuple[str, ...]]] = {}
    for group, (_summary, words) in GROUPS.items():
        for key, prefix in words.items():
            if (group, *key) != prefix:
                spellings.setdefault(prefix, []).append((group, *key))
    return spellings


def table() -> tuple[Alias, ...]:
    """Every live alias row, sorted by old spelling; each command has one canonical.

    Spellings removed in 0.99.16 (``removed.REMOVED``) are not rows: they no
    longer parse. ``with_removed`` adds them back for usage-line naming only.
    """
    rows: list[Alias] = []
    for prefix, groups in _canonical_spellings().items():
        preferred = [g for g in groups if any(g[: len(p)] == p for p in PREFERRED)]
        canonical = prefix if prefix[0] in TOP_LEVEL else (preferred or groups)[0]
        for spelling in (prefix, *groups):
            if spelling == canonical or spelling in REMOVED:
                continue
            since = "0.99.10" if {spelling, canonical} & ADDED else None
            since = since or _SINCE.get(spelling[0]) or _SINCE.get(canonical[0]) or _DEFAULT_SINCE
            rows.append(Alias(spelling, canonical, since, covers_permanent(spelling)))
    for key, old in EXPORT_WORDS.items():  # `bom export` (permanent) -> `export bom`
        if old not in REMOVED:
            rows.append(Alias(old, ("export", *key), "0.99.10", covers_permanent(old)))
    return tuple(sorted(rows))


def with_removed() -> tuple[Alias, ...]:
    """``table()`` plus one row per removed spelling (old parser -> canonical name)."""
    gone = tuple(Alias(old, new, REMOVED_IN) for old, new in REMOVED.items())
    return tuple(sorted((*table(), *gone)))


def canonical(argv: list[str] | tuple[str, ...]) -> tuple[str, ...] | None:
    """The canonical argv prefix for the longest alias *argv* starts with."""
    row = _match(tuple(argv))
    return row.new if row else None


def _match(argv: tuple[str, ...]) -> Alias | None:
    best: Alias | None = None
    for row in table():
        if argv[: len(row.old)] == row.old and (best is None or len(row.old) > len(best.old)):
            best = row
    return best


def covers_permanent(prefix: tuple[str, ...]) -> bool:
    """Whether an alias spelled *prefix* would also match permanent argv."""
    return any(entry[: len(prefix)] == prefix for entry in PERMANENT_ARGV)


def spellings(name: str) -> tuple[str, list[str]]:
    """(canonical, aliases) for the top-level command *name*, space-joined."""
    target = canonical((name,)) or (name,)
    others = sorted(" ".join(row.old) for row in table() if row.new == target)
    return " ".join(target), others


def help_rows() -> list[dict]:
    """The table as ``tine help --json`` publishes it under ``aliases``."""
    return [
        {
            "alias": " ".join(row.old),
            "canonical": " ".join(row.new),
            "since": row.since,
            "deprecated": False,  # every deprecated spelling was removed in 0.99.16
            "permanent": row.permanent,
        }
        for row in table()
    ]


__all__ = [
    "ADDED",
    "PERMANENT_ARGV",
    "PREFERRED",
    "TOP_LEVEL",
    "Alias",
    "canonical",
    "help_rows",
    "covers_permanent",
    "spellings",
    "table",
    "with_removed",
]
