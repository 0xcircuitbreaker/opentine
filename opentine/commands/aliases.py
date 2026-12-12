"""One alias table: every spelling of a command, which one is canonical, and why.

The CLI layout proposal moves commands into groups in batches. Each move keeps
the old spelling working as an alias until 1.0 (docs/DEPRECATION.md §5.1), so
before anything moves there is one table that says, for every command reachable
by more than one argv prefix, which spelling is **canonical** and which are
**aliases**, with the release an alias appeared in (``since``), whether it is
``deprecated`` (prints the opt-in stderr notice) and whether it is
``permanent`` (never removed, never warns: hooks, CI and IDEs call it).

The rows are derived from ``registry.GROUPS`` (a group word that stands for an
old verb's argv prefix) plus the canonical choices below, so a group move is one
edit to ``GROUPS`` and, when the new spelling becomes canonical, to
``TOP_LEVEL``. ``tine help --json`` publishes the table; the must-resolve test
(tests/test_cli_alias_table.py) checks every row parses to one handler.
"""

from __future__ import annotations

from typing import NamedTuple

from opentine.commands.permanent_argv import PERMANENT_ARGV
from opentine.commands.registry import EXPORT_WORDS, FLAG_VERBS, GROUPS, PLUMBING


class Alias(NamedTuple):
    """``old`` argv prefix reaches the same handler as ``new`` (the canonical one)."""

    old: tuple[str, ...]
    new: tuple[str, ...]
    since: str
    deprecated: bool = False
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

# Top-level verbs batch 3 moved into a group (old spelling deprecated); the demoted
# git verbs (reset, branch, config, tag, cherry-pick) keep a non-deprecated alias.
BATCH3: tuple[str, ...] = (
    "hold", "object", "context", "watch", "purge", "retention", "publish", "tenant",
    "timestamp", "witness", "scitt", "keyless", "verify-report", "provenance", "proxy",
    "attest", "verify-tag", "who", "actions", "touched", "audit", "experts",
)  # fmt: skip

# Top-level verbs batch 4 moved into eval/study/safety (``incident`` stays permanent:
# the frozen ``incident record`` argv) and the old export spellings (``bom export``
# stays permanent, FREEZE.md).
BATCH4: tuple[str, ...] = (
    "evaluate", "judge", "label", "inspect", "auditor",
    "experiment", "reproduce", "uplift", "elicit", "trends", "sabotage",
    "case", "threshold", "tripwire", "organism", "oversight", "containment", "integrity",
    "interp", "monitor", "compliance", "audit-kit", "view",
)  # fmt: skip

# Non-deprecated group spellings batch 3 added (their rows date from 0.99.10).
ADDED: frozenset[tuple[str, ...]] = frozenset({
    ("repo", "tag"), ("repo", "cherry-pick"), ("trust", "custody"), ("agent", "why"),
    ("key", "generate"),
    # CLI layout batch 5: low-level ``repo-*`` verbs as hidden ``tine repo`` members.
    *(("repo", v) for v in PLUMBING),
})  # fmt: skip

# Old spellings that print the deprecation notice (docs/DEPRECATION.md §8).
DEPRECATED_SINCE: dict[tuple[str, ...], str] = {
    ("keys", "lint"): "0.85",
    ("plugin", "export"): "0.85",
    ("price",): "0.85",
    # CLI layout batch 1: ``share link`` and ``export`` are the canonical nouns.
    **{("share-link", v): "0.99.9" for v in ("create", "revoke", "list")},
    **{("share", v): "0.99.9" for v in ("create", "revoke", "list")},
    ("exports",): "0.99.9",
    ("remote", "rm"): "0.99.9",
    # CLI layout batch 2: ``tine hub verdicts|delist-verdict|export`` is the hub command.
    **{("feed", v): "0.99.10" for v in ("hub", "report", "export")},
    # CLI layout batch 3: repo/share/trust/key/agent regrouping and ``fork --onto``.
    **{(v,): "0.99.10" for v in BATCH3},
    ("op", "log"): "0.99.10",
    ("op", "verify"): "0.99.10",
    ("trust", "keygen"): "0.99.10",
    ("rebase",): "0.99.10",
    # CLI layout batch 4: eval/study/safety groups and ``export evidence|html``.
    **{(v,): "0.99.10" for v in BATCH4},
    ("trust", "evaluate"): "0.99.10",
    ("evidence", "export"): "0.99.10",
}

# Group spellings preferred as canonical over the first one ``GROUPS`` lists.
PREFERRED: tuple[tuple[str, ...], ...] = (
    ("share", "link"), ("key", "generate"), ("eval", "score"),
)  # fmt: skip

# Aliases inside one parser, not expressible as a group word: (old, new, since).
SAME_PARSER: tuple[tuple[tuple[str, ...], tuple[str, ...], str], ...] = (
    (("exports",), ("export",), "0.95"),
    (("remote", "rm"), ("remote", "remove"), "0.16"),
)


def _canonical_spellings() -> dict[tuple[str, ...], list[tuple[str, ...]]]:
    """Old-verb argv prefix -> every group spelling of it, in ``GROUPS`` order."""
    spellings: dict[tuple[str, ...], list[tuple[str, ...]]] = {}
    for group, (_summary, words) in GROUPS.items():
        for key, prefix in words.items():
            if (group, *key) != prefix:
                spellings.setdefault(prefix, []).append((group, *key))
    return spellings


def table() -> tuple[Alias, ...]:
    """Every alias row, sorted by old spelling; each command has one canonical."""
    rows: list[Alias] = []
    for prefix, groups in _canonical_spellings().items():
        preferred = [g for g in groups if any(g[: len(p)] == p for p in PREFERRED)]
        canonical = prefix if prefix[0] in TOP_LEVEL else (preferred or groups)[0]
        for spelling in (prefix, *groups):
            if spelling == canonical:
                continue
            since = "0.99.10" if {spelling, canonical} & ADDED else None
            since = since or _SINCE.get(spelling[0]) or _SINCE.get(canonical[0]) or _DEFAULT_SINCE
            permanent = covers_permanent(spelling)
            deprecated = spelling in DEPRECATED_SINCE and not permanent
            rows.append(Alias(spelling, canonical, DEPRECATED_SINCE.get(spelling, since),
                              deprecated=deprecated, permanent=permanent))  # fmt: skip
    for verb, (flag, target, _old_flag) in FLAG_VERBS.items():  # `rebase` -> `fork --onto`
        rows.append(Alias(target, (verb, flag), DEPRECATED_SINCE[target], deprecated=True))
    exports = tuple((old, ("export", *key), "0.99.10") for key, old in EXPORT_WORDS.items())
    for old, new, since in (*SAME_PARSER, *exports):
        permanent = covers_permanent(old)
        deprecated = old in DEPRECATED_SINCE and not permanent
        rows.append(Alias(old, new, DEPRECATED_SINCE.get(old, since), deprecated, permanent))
    return tuple(sorted(rows))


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


def deprecated_row(argv: list[str]) -> Alias | None:
    """The deprecated alias *argv* uses; permanent argv never matches one."""
    row = _match(tuple(argv))
    return row if row is not None and row.deprecated else None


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
            "deprecated": row.deprecated,
            "permanent": row.permanent,
        }
        for row in table()
    ]


__all__ = [
    "ADDED",
    "BATCH3",
    "BATCH4",
    "DEPRECATED_SINCE",
    "PERMANENT_ARGV",
    "PREFERRED",
    "SAME_PARSER",
    "TOP_LEVEL",
    "Alias",
    "canonical",
    "deprecated_row",
    "help_rows",
    "covers_permanent",
    "spellings",
    "table",
]
