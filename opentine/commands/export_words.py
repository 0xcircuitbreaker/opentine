"""``tine export KIND ...``: one argv rewrite, and a hint when KIND is a ``--format``.

``tine export RUN --format F`` renders one run; a kind that needs its own
arguments (``slsa``, ``bom``, ``evidence``, ... -- ``registry.EXPORT_KINDS``) has its
own parser, and ``tine export KIND ...`` is rewritten to it before parsing. A run
whose file or id is the word itself keeps its meaning: ``tine export html``
exports the run named ``html``.

The two are easy to mix up, so ``tine export atif RUN`` and ``tine export RUN
--format slsa`` are usage errors (exit 2) that name the spelling that works.
"""

from __future__ import annotations

import argparse
import os

from opentine.commands.registry import EXPORT_KINDS


def _names_a_run(word: str) -> bool:
    """Whether *word* is a run: a file, or an id under .tine_runs."""
    from opentine.commands.common import _find_run

    return os.path.exists(word) or _find_run(word) is not None


def _formats(parser: argparse.ArgumentParser) -> list[str]:
    return list(parser._option_string_actions["--format"].choices or ())


def _given_format(words: list[str]) -> str | None:
    """The value of ``--format`` in *words*, however it is spelled out."""
    for at, word in enumerate(words):
        if word.startswith("--format="):
            return word.partition("=")[2]
        if word == "--format" and at + 1 < len(words):
            return words[at + 1]
    return None


def rewrite(parser: argparse.ArgumentParser, argv: list[str]) -> list[str]:
    """The argv ``tine export KIND ...`` stands for; any other argv is unchanged."""
    if len(argv) < 2 or argv[0] != "export":
        return argv
    word, rest = argv[1], argv[2:]
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    export = sub.choices["export"]
    if word in EXPORT_KINDS and not _names_a_run(word):
        return [*EXPORT_KINDS[word][0], *rest]
    if word in _formats(export) and not _names_a_run(word):
        run = next((w for w in rest if not w.startswith("-")), "RUN")
        export.error(f"{word!r} is a format, not a kind of export; "
                     f"did you mean `tine export {run} --format {word}`?")  # fmt: skip
    if (kind := _given_format(argv[1:])) in EXPORT_KINDS:
        export.error(f"{kind!r} is a kind of export, not a format; "
                     f"did you mean `tine export {kind} ...`?")  # fmt: skip
    return argv


def describe(export: argparse.ArgumentParser) -> None:
    """List the kinds in ``tine export --help``, which argparse does not know about."""
    width = max(map(len, EXPORT_KINDS))
    rows = [f"  {name:<{width}}  {summary}" for name, (_, summary) in EXPORT_KINDS.items()]
    export.formatter_class = argparse.RawDescriptionHelpFormatter
    export.epilog = "\n".join(["kinds with arguments of their own (`tine export KIND --help`):",
                               *rows])  # fmt: skip


__all__ = ["describe", "rewrite"]
