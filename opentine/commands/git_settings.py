"""``tine repo config``: one repository's porcelain settings and their trust."""

from __future__ import annotations

import argparse

from opentine import _porcelain_config as porcelain
from opentine.commands.common import _terminal
from opentine.commands.json import emit
from opentine.commands.json_agent import say, wants_json
from opentine.repo import Repo


def _list(repo: Repo, args: argparse.Namespace, console, config: dict[str, str]) -> None:
    trusted = porcelain.is_trusted(repo.path)
    if wants_json(args):
        emit({"command": "config", "config": config, "trusted": trusted})
        return
    for key, value in sorted(config.items()):
        console.print(f"{_terminal(key)}={_terminal(value)}", highlight=False)
    if config and not trusted:
        console.print("[yellow]untrusted[/]: alias.* and hooks.* are ignored")


def config(args: argparse.Namespace, console) -> None:
    repo = Repo.open(args.repo)
    if args.trust:
        digest = porcelain.trust(repo.path)
        text = f"trusted {_terminal(porcelain.FILE_NAME)} ({digest[:12]})"
        done = {"command": "config", "action": "trust", "file": porcelain.FILE_NAME}
        say(args, console, text, {**done, "digest": digest})
        return
    settings = porcelain.load(repo.path)
    held = settings["config"]
    if args.list or not args.key:
        _list(repo, args, console, held)
        return
    key = porcelain.check_key(args.key)
    if args.value is None and not args.unset:
        if key not in held:
            raise SystemExit(1)
        if wants_json(args):
            emit({"command": "config", "key": key, "value": held[key]})
        else:
            console.print(_terminal(held[key]), highlight=False)
        return
    done = {"command": "config", "action": "unset", "key": key}
    if args.unset:
        done["changed"] = held.pop(key, None) is not None
    else:
        value = porcelain.check_value(key, args.value)
        done |= {"action": "set", "value": value, "changed": held.get(key) != value}
        held[key] = value
    porcelain.save(repo.path, settings)
    if wants_json(args):
        emit(done)


__all__ = ["config"]
