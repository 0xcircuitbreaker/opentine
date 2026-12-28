"""Every argv rewrite ``tine`` does before argparse runs, in order.

Root options (``tine --fips repo storage gc``) stay in front: each rewrite reads
the argv from the verb on, so it does not matter what precedes the verb.
"""

from __future__ import annotations

import argparse

from opentine.commands.export_words import rewrite as export_rewrite
from opentine.commands.fanout import split_command
from opentine.commands.fold import rewrite as fold_rewrite
from opentine.commands.groups import rewrite as group_rewrite
from opentine.commands.inspect import rewrite as inspect_rewrite
from opentine.commands.removed import lead


def expand(
    parser: argparse.ArgumentParser, argv: list[str]
) -> tuple[list[str], list[str], list[str]]:
    """``(typed, head, tail)``: *argv* as recorded, the argv to parse, and a member command."""
    at = lead(argv)
    options, verb = argv[:at], inspect_rewrite(argv[at:])  # `tine import inspect LOG`
    typed = [*options, *verb]
    verb = export_rewrite(parser, verb)  # `tine export slsa ...`
    verb = group_rewrite(verb)  # `tine repo storage gc` -> `tine gc`
    head, tail = split_command(verb)  # `tine fan-out ... -- CMD`: CMD is never parsed
    head = fold_rewrite(parser, head)  # `tine log --search Q` -> `tine search Q`
    return typed, [*options, *head], tail


__all__ = ["expand"]
