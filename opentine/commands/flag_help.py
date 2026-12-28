"""Help for the flags that mean the same thing on every command.

Most commands declare ``--repo``, ``--json`` and the remote flags in a loop and
never described them. ``describe_flags`` fills in the text where a command gave
none, if the flag has the usual shape; a command where it means something else
says so itself.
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


def _means_the_same(action: argparse.Action, name: str) -> bool:
    """Whether *action* is the common flag and not another one that shares its name.

    A ``--json FILE`` or a required ``--repo`` gets no text here, so the check
    that every flag has help asks its command for one.
    """
    if action.dest != name.strip("-").replace("-", "_") or action.required:
        return False
    if name in ("--json", "--allow-insecure"):
        return isinstance(action, argparse._StoreTrueAction)
    defaults = (None, ".") if name == "--repo" else (None,)
    return action.nargs is None and action.type is None and action.default in defaults


def describe_flags(root: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Give every undescribed common flag under *root* its shared help text."""
    for parser in walk(root):
        for action in parser._actions:
            if action.help is None:
                names = [n for n in action.option_strings if n in COMMON]
                action.help = next((COMMON[n] for n in names if _means_the_same(action, n)), None)
    return root


__all__ = ["COMMON", "describe_flags"]
