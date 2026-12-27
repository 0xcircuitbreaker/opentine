"""Help for the flags that mean the same thing on every command.

Most commands declare ``--repo``, ``--json`` and the remote flags in a loop and
never described them. ``describe_flags`` fills in the text where a command gave
none; a command where the flag means more than this says so itself.
"""

from __future__ import annotations

import argparse

from opentine.commands.flag_names import walk

COMMON: dict[str, str] = {
    "--repo": "The .tine repository (default: discover from the current directory)",
    "--json": "Print one JSON object instead of text",
    "--tenant": "The remote's tenant (default: the one its URL or `tine remote add` names)",
    "--token-file": "Read the bearer token from this file",
    "--allow-insecure": "Permit a cleartext http:// remote",
}


def describe_flags(root: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Give every undescribed common flag under *root* its shared help text."""
    for parser in walk(root):
        for action in parser._actions:
            if action.help is None:
                action.help = next(
                    (COMMON[name] for name in action.option_strings if name in COMMON), None
                )
    return root


__all__ = ["COMMON", "describe_flags"]
