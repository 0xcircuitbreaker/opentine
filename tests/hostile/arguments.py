"""A valid-looking argv for any leaf, from its parser alone, and where its values are."""

from __future__ import annotations

import argparse
import re

#: Values that name something in the fixture, by the parser's ``dest``.
GOOD = {
    "repo": ".", "root": ".", "key_file": "ed.key", "sign_key": "ed.key", "seal_key": "hmac.key",
    "ed25519_key_file": "ed.key", "ref": "heads/main", "commit": "HEAD", "rev": "HEAD",
    "remote": "origin", "url": "http://127.0.0.1:9/x", "webhook": "http://127.0.0.1:9/x",
    "endpoint": "http://127.0.0.1:9/x", "api_url": "http://127.0.0.1:9",
    "base_url": "http://127.0.0.1:9", "token_file": "token", "token_env": "FAKE_TOKEN",
    "api_key_env": "ANTHROPIC_API_KEY", "from_step": "1", "target": "heads/main",
    "run": "heads/main", "runs": "heads/main", "left": "heads/main", "right": "heads/other",
    "ours": "heads/main", "theirs": "heads/other", "old": "heads/main", "new": "heads/other",
    "run_a": "run0.tine", "run_b": "run1.tine", "run_id": "run0.tine", "dataset": "data.jsonl",
    "outputs": "outputs.json", "items": "data.jsonl", "score": "a=1", "claim": "{}",
    "sql": "select * from runs", "queue": "q", "holder": "me", "review_id": "r1", "spec": "p1",
    "name": "p1", "script": "script.py", "bundle": "b.bundle", "scorer": "exact",
    "metric": "score", "threshold": "0.5", "value": "0.5", "digest": "sha256:" + "a" * 64,
    "at": "2026-01-01T00:00:00Z", "discovered_at": "2026-01-01T00:00:00Z", "tenant": "local",
    "message": "m", "text": "t", "op": "0", "sha": "HEAD", "path": "folder", "paths": "folder",
    "folder": "folder", "destination": "dest", "archive": "b.bundle", "cmd": "true",
    "loop": "loop1", "key": "ed.key", "subject": "loop:demo",
    **dict.fromkeys(("artifact", "bad", "checkpoint", "good", "item", "listing", "requester",
                     "suite", "variant", "verdict"), "sha256:" + "a" * 64),
    "adapter": "openevolve", "issuer": "https://127.0.0.1:9", "judge": "openai:gpt-5",
    "message_file": "script.py", "refs": "heads/main", "rate": "0.5", "topic": "topic",
    "observed": "0.5", "version": "1", "project_id": "project1",
}  # fmt: skip
FROM_FIXTURE = {"pubkey": "pub", "to": "pub", "event_id": "event", "from_event": "event",
                "object_id": "run", "reviewer": "pub"}  # fmt: skip
_FILE = re.compile(r"file|json|path|report|manifest|record")
_PATH = re.compile(
    r"file|path|folder|dir|json|output|manifest|report|bundle|record|config|policy|plan|key|root|"
    r"evidence|artifact|lockfile|snapshot|proof|receipt", re.I)  # fmt: skip


def is_output(action: argparse.Action) -> bool:
    """Whether the argument names where the *caller* wants something written."""
    if action.dest in ("output", "out", "save", "destination") or action.dest.endswith("_out"):
        return True
    return bool(re.match(r"(also |optionally )?(write|save|export)\b", action.help or "", re.I))


def is_path(action: argparse.Action) -> bool:
    return bool(_PATH.search(f"{action.dest} {action.metavar or ''} {action.help or ''}"))


def takes_value(action: argparse.Action) -> bool:
    return action.nargs != 0 and not isinstance(action, _LISTED)


_LISTED = (argparse._HelpAction, argparse._SubParsersAction, argparse._VersionAction)


def good_value(action: argparse.Action, fixture: dict[str, str]) -> str:
    if action.choices:
        return str(next(iter(action.choices)))
    if action.type in (int, float):
        return "1"
    if action.dest in FROM_FIXTURE:
        return fixture[FROM_FIXTURE[action.dest]]
    if action.dest in GOOD:
        return GOOD[action.dest]
    if is_output(action):
        return f"out-{action.dest}"
    text = f"{action.help or ''} {action.metavar or ''}".lower()
    return "obj.json" if _FILE.search(text + action.dest) else "x1"


def base_argv(
    prog: str, parser: argparse.ArgumentParser, fixture: dict[str, str]
) -> tuple[list[str], list[tuple[int, argparse.Action]]]:
    """The leaf's required arguments, plus ``(index, action)`` of every value among them."""
    argv, slots = prog.split()[1:], []
    groups = {id(a): g for g in parser._mutually_exclusive_groups for a in g._group_actions}
    done: set[int] = set()
    for action in sorted(parser._actions, key=lambda a: not a.option_strings):
        group = groups.get(id(action))
        wanted = group is not None and group.required and id(group) not in done
        if isinstance(action, _LISTED) or not (action.required or wanted):
            continue
        if group is not None:
            done.add(id(group))
        if action.option_strings:
            argv.append(action.option_strings[-1])
        if takes_value(action):
            slots.append((len(argv), action))
            count = action.nargs if isinstance(action.nargs, int) else 1
            argv += [good_value(action, fixture)] * count
    dests = {a.dest for a in parser._actions if not a.required}
    if "key_file" in dests and "--key-file" not in argv:
        argv += ["--key-file", "ed.key"]
    return argv, slots
