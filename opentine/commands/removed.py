"""Spellings removed in 0.99.16: the pre-1.0 legacy CLI (docs/DEPRECATION.md §5.3).

Every row is a command spelling that was deprecated (0.85 to 0.99.10) and is
now gone; the canonical spelling it names reaches the same handler, so no
capability went with it. The map is for the error message only: a typed argv
that starts with a removed spelling fails with exit 2 (``tine-cli-error-1``
under ``--json``) and is never executed through the map.

Most old verbs are still the internal targets the group spellings are
rewritten to (``tine trust witness`` is parsed by the ``witness`` parser), so
their parsers stay; ``reject`` checks the argv as typed, before any rewrite.
"""

from __future__ import annotations

import sys

REMOVED_IN = "0.99.16"

_GROUPED: dict[str, tuple[str, ...]] = {
    "agent": ("actions", "audit", "experts", "touched", "who"),
    "trust": (
        "attest", "keyless", "provenance", "proxy", "scitt", "timestamp",
        "verify-report", "verify-tag", "witness",
    ),
    "safety": (
        "audit-kit", "case", "compliance", "containment", "integrity", "interp",
        "monitor", "organism", "oversight", "threshold", "tripwire",
    ),
    "eval": ("auditor", "inspect", "judge", "label"),
    "study": ("elicit", "experiment", "reproduce", "sabotage", "trends", "uplift"),
    "repo": ("context", "hold", "object"),
    "share": ("publish", "tenant"),
}  # fmt: skip

#: Removed spelling -> the canonical spelling that replaces it.
REMOVED: dict[tuple[str, ...], tuple[str, ...]] = {
    **{(verb,): (group, verb) for group, verbs in _GROUPED.items() for verb in verbs},
    **{(f"repo-{v}",): ("repo", v) for v in ("diff", "fork", "log", "resume", "search", "show")},
    ("repo-verify",): ("repo", "verify"),
    ("migrate-v3",): ("repo", "migrate", "--to-v3"),
    ("evaluate",): ("eval", "score"),
    ("evidence", "export"): ("export", "evidence"),
    ("exports",): ("export",),
    ("feed", "hub"): ("hub", "verdicts"),
    ("feed", "report"): ("hub", "delist-verdict"),
    ("feed", "export"): ("hub", "export"),
    ("keys",): ("key",),
    ("keys", "lint"): ("key", "lint"),
    ("op",): ("repo", "op"),
    ("op", "log"): ("repo", "op", "log"),
    ("op", "verify"): ("repo", "op", "verify"),
    ("plugin",): ("plugins",),
    ("plugin", "export"): ("plugins", "export"),
    ("price",): ("pricing", "reprice"),
    ("purge",): ("repo", "storage", "purge"),
    ("retention",): ("repo", "storage", "retention"),
    ("rebase",): ("fork", "--onto"),
    ("remote", "rm"): ("remote", "remove"),
    ("share", "create"): ("share", "link", "create"),
    ("share", "list"): ("share", "link", "list"),
    ("share", "revoke"): ("share", "link", "revoke"),
    ("share-link",): ("share", "link"),
    **{("share-link", v): ("share", "link", v) for v in ("create", "list", "revoke")},
    ("trust", "evaluate"): ("eval", "score"),
    ("trust", "keygen"): ("key", "generate"),
    ("view",): ("export", "html"),
    ("watch",): ("repo", "op", "watch"),
}

#: Top-level verbs that are only internal rewrite targets now: unlisted, untypable.
INTERNAL: frozenset[str] = frozenset(old[0] for old in REMOVED if len(old) == 1)

# Global flags that may precede the verb (``tine --fips ls``).
_GLOBALS: frozenset[str] = frozenset({"--no-compress", "--fips", "--for-legacy"})


def _lead(argv: list[str]) -> int:
    at = 0
    while at < len(argv):
        if argv[at] in _GLOBALS or argv[at].startswith("--format="):
            at += 1
        elif argv[at] == "--format" and at + 1 < len(argv):
            at += 2
        else:
            break
    return at


def match(argv: list[str] | tuple[str, ...]) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """``(removed, replacement)`` for the longest removed spelling *argv* starts with."""
    words = tuple(argv[_lead(list(argv)) :])
    best = None
    for old, new in REMOVED.items():
        if words[: len(old)] == old and (best is None or len(old) > len(best[0])):
            best = (old, new)
    return best


def message(old: tuple[str, ...], new: tuple[str, ...]) -> str:
    return f"`tine {' '.join(old)}` was removed in {REMOVED_IN}; use `tine {' '.join(new)}`"


def reject(argv: list[str]) -> None:
    """Exit 2 with one usage line when *argv*, as typed, uses a removed spelling."""
    if found := match(argv):
        print(f"tine: error: {message(*found)}", file=sys.stderr)
        raise SystemExit(2)


def shown(command: str) -> str:
    """How errors name the internal verb *command*: its canonical spelling."""
    if command == "rebase":  # `fork --onto` renames its flag; errors say `tine fork`
        return "fork"
    return " ".join(REMOVED.get((command,), (command,)))


def is_removed_path(path: tuple[str, ...]) -> bool:
    """Whether the parser at *path* (choice names from the root) is a removed spelling."""
    return path in REMOVED or (len(path) >= 1 and path[0] in INTERNAL)


__all__ = [
    "INTERNAL",
    "REMOVED",
    "REMOVED_IN",
    "is_removed_path",
    "match",
    "message",
    "reject",
    "shown",
]
