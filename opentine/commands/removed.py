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

from opentine.commands.permanent_argv import PERMANENT_ARGV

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

# Root options that may precede the verb (``tine --fips ls``): name -> takes a value.
# argparse also accepts a unique prefix (``--fip``) and stops at ``--``.
_GLOBALS: dict[str, bool] = {
    "--no-compress": False, "--fips": False, "--for-legacy": False, "--format": True,
    "--writer-format": True,
}  # fmt: skip
# Root options that end the parse before any verb runs: nothing is removed there.
_STOPS = frozenset({"-h", "--help", "-V", "--version"})


def _option(word: str) -> str | None:
    """The root option *word* names, exactly or as argparse's unique prefix."""
    name = word.partition("=")[0]
    known = [*_GLOBALS, *(stop for stop in _STOPS if stop.startswith("--"))]
    hits = [option for option in known if option == name or option.startswith(name)]
    return name if name in known else (hits[0] if len(hits) == 1 else None)


def lead(argv: list[str]) -> int:
    """How many leading words are root options, so ``argv[lead(argv):]`` starts at the verb.

    An unknown leading option (``--json``) counts as one word: argparse refuses
    it, and a removed verb after it must still be named as removed.
    """
    at = 0
    while at < len(argv) and argv[at].startswith("-") and argv[at] != "-":
        word = argv[at]
        if word == "--":
            return at + 1
        option = _option(word) if word.startswith("--") else word
        if option in _STOPS:
            return len(argv)
        takes_value = _GLOBALS.get(option or "", False) and "=" not in word
        at += 2 if takes_value else 1
    return at


def _typed(argv: list[str]) -> tuple[str, ...]:
    """The command words of *argv*; ``tine help [--json] WORDS`` names WORDS."""
    words = argv[lead(argv) :]
    if words[:1] == ["help"]:
        words = [word for word in words[1:] if not word.startswith("-")]
    return tuple(words)


def _command(entry: tuple[str, ...]) -> tuple[str, ...]:
    words = _typed(list(entry))
    return words[: next((i for i, w in enumerate(words) if w.startswith("-")), len(words))]


# The command words of each permanent argv (``monitor gate``): never removed.
_KEPT: frozenset[tuple[str, ...]] = frozenset(_command(e) for e in PERMANENT_ARGV) - {()}


def match(argv: list[str] | tuple[str, ...]) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """``(removed, replacement)`` for the longest removed spelling *argv* starts with."""
    words = _typed(list(argv))
    if any(words[: len(kept)] == kept for kept in _KEPT):
        return None  # `tine monitor gate`: permanent hook argv under a removed verb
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
    "lead",
    "match",
    "message",
    "reject",
    "shown",
]
