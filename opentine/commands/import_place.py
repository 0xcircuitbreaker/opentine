"""Which refs ``tine import`` wrote, in words."""

from __future__ import annotations

from typing import Any

from opentine.commands.common import BRAND, _terminal, console


def print_refs(repo_path: Any, target: Any) -> None:
    """``Repo: PATH ref=NAME``, and whether heads/main started or nothing moved."""
    more = ""
    if "heads/main" in target.refs and target.ref != "heads/main":
        more = " (and heads/main, which this repository did not have)"
    elif target.reused:
        more = " (this session was already imported)"
    text = f"[{BRAND}]Repo:[/] {_terminal(repo_path)} ref={_terminal(target.ref)}{more}"
    console.print(text, soft_wrap=True)


__all__ = ["print_refs"]
