"""``tine enable [--agent NAME] [--dry-run] --repo PATH`` and ``tine disable``.

``enable`` points each agent CLI's hook file at the per-turn protocol
(:mod:`opentine._enable_shims`) and sets ``hooks.capture`` in the repository's
porcelain config, which only counts once that file is trusted (it stays trusted
when ``tine enable`` is the writer of an already-trusted or brand-new file).
``--dry-run`` prints the exact edit as a unified diff and writes nothing.

Before the first edit of a file its original bytes (or its absence) are saved to
``$XDG_CONFIG_HOME/opentine/enabled/<agent>.json`` with the digest of what
``enable`` wrote. ``disable`` puts those bytes back **byte for byte** when the
file is still exactly what ``enable`` wrote; if it was edited since, only the
shim entries are removed (the user's later edits are kept) and that is said.
"""

from __future__ import annotations

import argparse
import base64
import difflib
import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from opentine import _json_shallow, _safe_write
from opentine._canon import atomic_write_text
from opentine._codec_io import atomic_write_bytes
from opentine._config_home import config_dir
from opentine._enable_native import NATIVE
from opentine._enable_shims import render, with_shims, without_shims
from opentine.commands.common import _terminal, console
from opentine.commands.hook_agents import AGENTS, read_config
from opentine.commands.json import emit
from opentine.commands.json_agent import add_json, wants_json

ENABLE_AGENTS = tuple(sorted([*AGENTS, *NATIVE]))


def add_enable_parsers(subparsers: argparse._SubParsersAction) -> None:
    verbs = (
        ("enable", "Capture every agent turn through `tine hook capture`"),
        ("disable", "Remove the per-turn hooks, restoring each agent config"),
    )
    for verb, summary in verbs:
        parser = subparsers.add_parser(verb, help=summary)
        parser.add_argument(
            "--agent", action="append", choices=ENABLE_AGENTS,
            help="Only this agent CLI (repeatable; default: every one)",
        )  # fmt: skip
        parser.add_argument("--dry-run", action="store_true", help="Show the edit, write nothing")
        if verb == "enable":
            parser.add_argument("--repo", help="v3 repository the turns are recorded into")
        add_json(parser, "each agent's hook file and state (tine-cli-enable-1)")


def _state(name: str) -> Path:
    return config_dir("enabled", f"{name}.json")


def _bytes(path: Path) -> bytes | None:
    if path.is_symlink():
        raise ValueError(f"{path} is a symlink; edit its target by hand or pass a real file")
    return path.read_bytes() if path.exists() else None


def _diff(path: Path, old: bytes | None, new: bytes | None) -> str:
    lines = [(data or b"").decode("utf-8", "replace").splitlines(keepends=True)
             for data in (old, new)]  # fmt: skip
    name = str(path)
    text = "".join(difflib.unified_diff(*lines, fromfile=name, tofile=name))
    return text or f"(no change to {name})\n"


def _write(path: Path, data: bytes | None, mode: int | None) -> None:
    if data is None:
        path.unlink(missing_ok=True)
        return
    atomic_write_bytes(path, data, fsync=True)
    if mode is not None:
        os.chmod(path, mode)


def _config(name: str) -> Path:
    from opentine import _enable_native as native

    return native.config_path(name) if name in NATIVE else AGENTS[name].config()


def _added(document: dict[str, Any], name: str, repo: Path) -> dict[str, Any]:
    from opentine import _enable_native as native

    if name in NATIVE:
        return native.with_shims(document, name, repo)
    return with_shims(document, AGENTS[name], repo)


def _removed(document: dict[str, Any], name: str) -> dict[str, Any]:
    from opentine import _enable_native as native

    return native.without_shims(document, name) if name in NATIVE else without_shims(document)


def _enable_one(name: str, repo: Path, dry_run: bool, *, quiet: bool = False) -> dict[str, Any]:
    path = _config(name)
    original = _bytes(path)
    document = read_config(path)  # refuses non-JSON / non-object files before anything
    new = render(_added(document, name, repo))
    if dry_run:
        return _preview(name, path, original, new, quiet)
    state = _state(name)
    record = _json_shallow.loads_file(state.read_text(encoding="utf-8")) if state.exists() else None
    current = hashlib.sha256(original).hexdigest() if original is not None else None
    if record is None or record.get("written_sha256") != current:
        # First enable, or the file changed since ours: what is there now (minus any
        # shims) is the original to restore, so later edits are never rolled back.
        base = original if record is None else render(_removed(document, name))
        record = {
            "path": str(path),
            "existed": original is not None,
            "original": base64.b64encode(base or b"").decode("ascii"),
            "mode": path.stat().st_mode & 0o777 if original is not None else None,
        }
    mode = path.stat().st_mode & 0o777 if original is not None else 0o600
    _write(path, new, mode)
    record["written_sha256"] = hashlib.sha256(new).hexdigest()
    _safe_write.make_dir(state.parent)
    atomic_write_text(state, json.dumps(record, indent=2, sort_keys=True) + "\n")
    if not quiet:  # tine init --auto reports the row itself (and must keep --json clean)
        console.print(f"  {name:<12} enabled        {_terminal(path)}")
    return {"agent": name, "path": str(path), "state": "enabled"}


def _preview(name: str, path: Path, old: bytes | None, new: bytes | None, quiet: bool) -> dict:
    diff = _diff(path, old, new)
    if not quiet:
        console.print(diff, markup=False, end="")
    return {"agent": name, "path": str(path), "state": "preview", "diff": diff}


def _disable_one(name: str, dry_run: bool, *, quiet: bool = False) -> dict[str, Any]:
    state = _state(name)
    record: dict[str, Any] | None = None
    if state.exists():
        record = _json_shallow.loads_file(state.read_text(encoding="utf-8"))
    path = Path(record["path"]) if record else _config(name)
    current = _bytes(path)
    note = "restored"
    if (
        record
        and current is not None
        and (hashlib.sha256(current).hexdigest() == record.get("written_sha256"))
    ):
        target = base64.b64decode(record["original"]) if record["existed"] else None
    elif current is None:
        target, note = None, "absent"
    else:
        target, note = render(_removed(read_config(path), name)), "shims removed (edited since)"
        if _json_shallow.loads_file(target) == _json_shallow.loads_file(current):
            target, note = current, "unchanged"
    if dry_run:
        return _preview(name, path, current, target, quiet)
    if target != current:
        _write(path, target, record.get("mode") if record else None)
    state.unlink(missing_ok=True)
    if not quiet:
        console.print(f"  {name:<12} {note:<14} {_terminal(path)}", markup=False)
    return {"agent": name, "path": str(path), "state": note}


def _set_capture(repo: Path, *, quiet: bool = False) -> bool:
    """Turn ``hooks.capture`` on; whether it counts yet (the file is trusted)."""
    from opentine import _porcelain_config as porcelain

    settings = porcelain.load(repo)
    if settings["config"].get("hooks.capture") != "true":
        settings["config"]["hooks.capture"] = "true"
        porcelain.save(repo, settings)
    trusted = porcelain.is_trusted(repo)
    if not trusted and not quiet:
        console.print("hooks.capture is set but this repository's config is not trusted: "
                      "review it, then run `tine config --trust`.", markup=False)  # fmt: skip
    return trusted


def _run(args: argparse.Namespace, enable: bool) -> None:
    repo = None
    if enable:
        from opentine.commands.hook import _repo

        repo = _repo(args.repo)
    failed, quiet = False, wants_json(args)
    rows: list[dict[str, Any]] = []
    for name in args.agent or ENABLE_AGENTS:
        try:
            if enable:
                assert repo is not None
                rows.append(_enable_one(name, repo, args.dry_run, quiet=quiet))
            else:
                rows.append(_disable_one(name, args.dry_run, quiet=quiet))
        except (OSError, ValueError) as exc:
            failed = True
            rows.append({"agent": name, "state": "refused", "reason": str(exc)})
            if not quiet:
                console.print(f"  [red]{name:<12} refused[/]        {_terminal(exc)}")
    body: dict[str, Any] = {"dry_run": args.dry_run, "agents": rows, "ok": not failed}
    if enable and not args.dry_run and not failed:
        assert repo is not None
        body["capture_trusted"] = _set_capture(repo, quiet=quiet)
    if quiet:
        emit({"command": args.command, **body})
    if failed:
        raise SystemExit(1)


def cmd_enable(args: argparse.Namespace) -> None:
    _run(args, True)


def cmd_disable(args: argparse.Namespace) -> None:
    _run(args, False)


COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {
    "enable": cmd_enable,
    "disable": cmd_disable,
}

__all__ = ["COMMANDS", "add_enable_parsers", "cmd_disable", "cmd_enable"]
