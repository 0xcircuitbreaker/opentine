"""Structured ``--json`` for the agent-facing leaves that used to wrap text (0.99.12).

Until 0.99.12 ``init``, ``clone``, ``record``, ``fork``, ``resume``, ``reset`` and
the ``remote`` verbs only had the fallback ``--json`` of
:mod:`opentine.commands.json_fallback`: their human text inside an ``output``
string, which an agent had to screen-scrape. Each now writes its own object,
named by ``command`` and published as a ``tine-cli-<command>-1`` schema
(:mod:`opentine.schemas.defs_cli_agent`). The human output without ``--json`` is
unchanged.

A child process cannot share stdout with the JSON document, so under ``--json``
``tine record`` hands the recorded program fd 2 as its stdout
(:func:`child_stdio`): the program's output still reaches the terminal, and
stdout carries exactly one JSON object.
"""

from __future__ import annotations

import argparse
import os
from typing import Any

from opentine.commands.json import emit

FALLBACK_DEST = "json_fallback"


def add_json(parser: argparse.ArgumentParser, what: str) -> None:
    """A leaf's own ``--json`` (so the fallback wrapper leaves it alone)."""
    parser.add_argument("--json", action="store_true", help=f"Emit {what} as one JSON object")


def wants_json(args: argparse.Namespace) -> bool:
    """``--json`` was typed on a leaf that writes its own object."""
    return bool(getattr(args, "json", False)) and not getattr(args, FALLBACK_DEST, False)


def add_document_json(parser: argparse.ArgumentParser, what: str) -> None:
    """``--json`` on a leaf whose stdout is a document other tools read byte for byte.

    ``output.format = json`` does not turn it on: ``tine trust timestamp data RUN >
    bound.txt`` must write the same bytes whatever the user's default is.
    """
    add_json(parser, what)
    parser.set_defaults(json_typed_only=True)


def child_stdio(args: argparse.Namespace) -> dict[str, Any]:
    """``Popen`` keywords for a child: its stdout goes to fd 2 under ``--json``."""
    return {"stdout": 2} if wants_json(args) else {}


def say(args: argparse.Namespace, console: Any, text: str, payload: dict[str, Any]) -> None:
    """Print *text*, or under ``--json`` emit *payload* instead."""
    if wants_json(args):
        emit(payload)
    else:
        console.print(text)


def _abs(path: Any) -> str:
    """Every ``path`` in an agent-facing object is absolute, so it survives a ``cd``."""
    return os.path.abspath(os.fspath(path))


def init_payload(path: Any, *, bare: bool) -> dict[str, Any]:
    return {"command": "init", "path": _abs(path), "bare": bare, "auto": False}


def emit_init_auto(path: Any, result: dict[str, Any]) -> None:
    emit({"command": "init", "path": _abs(path), "bare": False, "auto": True,
          "status": result["status"], "steps": result["steps"]})  # fmt: skip


def clone_payload(args: argparse.Namespace, path: Any) -> dict[str, Any]:
    return {"command": "clone", "path": _abs(path), "remote": args.remote, "ref": args.ref}


def emit_record(
    run: Any, output: Any, code: int, *, witnessed: bool, denied: int, repo: Any = None
) -> None:
    body = {"command": "record", "run_id": run.id, "path": _abs(output), "exit_code": code,
            "status": str(getattr(run.status, "value", run.status)), "steps": len(run.steps),
            "witnessed": witnessed, "budget_denied": denied}  # fmt: skip
    if repo is not None:  # --ref: the repository run oid, for fork/diff/promote
        body["repo"] = repo
    emit(body)


def emit_fork(run: Any, forked: Any, step_id: str, output: Any, edited: str | None) -> None:
    emit({"command": "fork", "run_id": forked.id, "forked_from": run.id, "from_step": step_id,
          "path": _abs(output), "steps": len(forked.steps), "edited_step": edited})  # fmt: skip


def emit_resume(run: Any, path: Any, *, signature_removed: bool) -> None:
    emit({"command": "resume", "run_id": run.id, "path": _abs(path), "steps": len(run.steps),
          "signature_removed": signature_removed})  # fmt: skip


def export_receipt(args: argparse.Namespace, *, run_id: str, **body: Any) -> dict[str, Any]:
    """``tine export --json``: the run, and its ``document`` or the ``output`` it went to."""
    return {"command": "export", "format": args.format, "run_id": run_id, **body}


def migrated(
    source: Any, before: str, after: str, *, dry_run: bool = False, changed: bool = True,
    output: Any = None, **body: Any,
) -> dict[str, Any]:  # fmt: skip
    """``tine migrate --json``: ``path`` only when a file was written."""
    # One spelling per version: the v4 writer says "tine/2", the legacy one "0 (legacy 0.1.0)".
    before = before.removeprefix("tine/").partition(" ")[0]
    out = {"command": "migrate", "source": str(source), "from": before, "to": after,
           "dry_run": dry_run, "changed": changed, **body}  # fmt: skip
    return out if output is None else {**out, "path": str(output)}


def reset_payload(repo: Any, ref: str, old: str | None, new: str) -> dict[str, Any]:
    return {"command": "reset", "repo": str(repo.path), "ref": ref, "old": old, "new": new}


def remote_payload(repo: Any, action: str, name: str, remotes: dict[str, Any]) -> dict[str, Any]:
    return {"command": "remote", "repo": str(repo.path), "action": action, "name": name,
            "remotes": remotes}  # fmt: skip


__all__ = [
    "add_document_json",
    "add_json",
    "child_stdio",
    "clone_payload",
    "emit_fork",
    "emit_init_auto",
    "emit_record",
    "emit_resume",
    "export_receipt",
    "init_payload",
    "migrated",
    "remote_payload",
    "reset_payload",
    "say",
    "wants_json",
]
