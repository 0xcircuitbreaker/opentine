"""The cases: every leaf's valid call, then one hostile change to it at a time."""

from __future__ import annotations

import argparse
import hashlib
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from tests.hostile import attacks
from tests.hostile.arguments import base_argv, is_output, is_path, takes_value
from tests.hostile.text import ESC

#: They answer until stopped, so a run ends when the time for one is over.
SERVERS = re.compile(
    r"^tine (serve|repo serve|ui|mcp serve|mcp-proxy|ingest serve|trust witness serve)$"
    r"|(monitor run|monitor heartbeat|op watch)$"
)
WORDS = {
    "missing": "no-such-thing",
    "escname": f"n{ESC.replace('/', '')}",
    "traversal": "../outside/victimdir/new",
    "dashopt": "--output=../outside/victimdir/pwn",
    "surrogate": "\udcff\udcfe",
    "long": "A" * 5000,
    "newline": "a\nb: c",
    "blank": "",
}
INPUT = "hostile-input"
#: Folders these make where the caller says.
MAKES = {("tine repo worktree add", "path"), ("tine stop init", "channel")}


@dataclass(frozen=True)
class Case:
    prog: str
    kind: str
    argv: list[str]
    prepare: Callable[[Path], object] | None = None

    @property
    def id(self) -> str:
        return f"{self.prog[5:]}|{self.kind}"

    @property
    def server(self) -> bool:
        return bool(SERVERS.search(self.prog)) or not {"-f", "--follow"}.isdisjoint(self.argv)


def _make(kind: str, w: Path) -> None:
    attacks.FILES[kind](w / INPUT)


def _word(argv: list[str], index: int, action: argparse.Action, value: str) -> list[str]:
    if value and not value.startswith("--"):
        return [*argv[:index], value, *argv[index + 1 :]]
    if action.option_strings:
        return [*argv[: index - 1], f"{action.option_strings[-1]}={value}", *argv[index + 1 :]]
    return [*argv[:index], *argv[index + 1 :], "--", value]


def of_leaf(prog: str, parser: argparse.ArgumentParser, fixture: dict[str, str]) -> Iterator[Case]:
    argv, slots = base_argv(prog, parser, fixture)
    yield Case(prog, "valid", argv)
    if "--json" in parser._option_string_actions:
        yield Case(prog, "valid-json", [*argv, "--json"])
    for index, action in slots:
        if action.dest == "action" and action.choices:
            for choice in list(action.choices)[1:]:
                chosen = [*argv[:index], str(choice), *argv[index + 1 :], "--json"]
                yield Case(prog, f"action-{choice}", chosen)
        if action.choices or action.type in (int, float):
            continue
        for kind, word in WORDS.items():
            chosen = is_output(action) or (prog, action.dest) in MAKES
            if kind in ("traversal", "dashopt") and chosen:
                continue  # the caller asked for that file
            yield Case(prog, f"{action.dest}={kind}", _word(argv, index, action, word))
        for kind in attacks.FILES:
            if kind in ("dangling", "symlink") and is_output(action):
                continue  # writing through a link the caller named is their choice too
            if is_path(action) or kind in ("binary", "symlink", "dir", "escjson"):
                changed = [*argv[:index], INPUT, *argv[index + 1 :]]
                yield Case(prog, f"{action.dest}={kind}", changed, partial(_make, kind))
    for action in parser._actions:
        plain = action.choices or action.type in (int, float)
        if action.option_strings and not action.required and takes_value(action):
            if not plain and is_path(action):
                changed = [*argv, action.option_strings[-1], INPUT]
                for kind in ("binary", "escjson", "symlink", "dangling", "deep"):
                    if kind in ("dangling", "symlink") and is_output(action):
                        continue
                    yield Case(prog, f"{action.dest}={kind}", changed, partial(_make, kind))
    for kind in attacks.REPO:
        yield Case(prog, f"repo-{kind}", argv, partial(attacks.damage, kind=kind))


def rank(seed: int, case: Case) -> int:
    """A case's place in the order *seed* gives, whatever else is in the list."""
    return int(hashlib.sha256(f"{seed}|{case.id}".encode()).hexdigest()[:12], 16)


def every(leaves: dict[str, argparse.ArgumentParser], fixture: dict[str, str]) -> list[Case]:
    return [case for prog, parser in leaves.items() for case in of_leaf(prog, parser, fixture)]


def sample(cases: list[Case], count: int, seed: int) -> list[Case]:
    """*count* cases that end by themselves, chosen by *seed*."""
    return sorted((c for c in cases if not c.server), key=partial(rank, seed))[:count]


def shard(cases: list[Case], index: int, total: int) -> list[Case]:
    return [case for case in cases if rank(0, case) % total == index]
