"""JSON Schemas for the agent-facing leaves that left the fallback wrapper (0.99.12).

Each was ``{"command", "exit_code", "output"}`` text until 0.99.12; the objects are
written by :mod:`opentine.commands.json_agent`. New ids, so no frozen schema moved.
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import doc, open_, opt

STR: dict[str, Any] = {"type": "string"}
INT: dict[str, Any] = {"type": "integer", "minimum": 0}
BOOL: dict[str, Any] = {"type": "boolean"}
_REMOTE = open_(["url"], {"url": STR, "tenant": STR, "token_file": STR, "project": STR})


def _cli(name: str, title: str, description: str, required: list[str],
         props: dict[str, Any]) -> tuple[str, dict[str, Any]]:  # fmt: skip
    stem = f"tine-cli-{name}-1"
    return stem, doc(stem, title, description, open_(["command", *required], {
        "command": {"const": name}, **props}))  # fmt: skip


_DEFS = [
    _cli("init", "tine init --json", "The repository `tine init` created or reopened; with "
         "`--auto`, the setup steps and their overall status (`fail` exits 1).",
         ["path", "bare", "auto"], {"path": STR, "bare": BOOL, "auto": BOOL,
         "status": STR, "steps": {"type": "array", "items": open_(["step", "status"], {
             "step": STR, "status": STR})}}),
    _cli("clone", "tine clone --json", "Where `tine clone` wrote the repository.",
         ["path", "remote", "ref"], {"path": STR, "remote": STR, "ref": STR}),
    _cli("record", "tine record --json", "The run `tine record` saved. The exit status is "
         "the recorded program's own; its stdout went to stderr.",
         ["run_id", "path", "exit_code", "status", "steps", "witnessed", "budget_denied"],
         {"run_id": STR, "path": STR, "exit_code": {"type": "integer"}, "status": STR,
          "steps": INT, "witnessed": BOOL, "budget_denied": INT}),
    _cli("fork", "tine fork --json", "The forked run, where it was saved and the step it "
         "forked from; `edited_step` is the rewritten step under `--edit`.",
         ["run_id", "forked_from", "from_step", "path", "steps", "edited_step"],
         {"run_id": STR, "forked_from": STR, "from_step": STR, "path": STR, "steps": INT,
          "edited_step": opt(STR)}),
    _cli("resume", "tine resume --json", "The resumed run, rewritten in place; "
         "`signature_removed` says the save dropped a signature (re-run `tine sign`).",
         ["run_id", "path", "steps", "signature_removed"],
         {"run_id": STR, "path": STR, "steps": INT, "signature_removed": BOOL}),
    _cli("reset", "tine reset --json", "The ref `tine reset` moved: `old` is the oid it "
         "held (null for a new ref), `new` the oid it holds now.",
         ["repo", "ref", "old", "new"], {"repo": STR, "ref": STR, "old": opt(STR), "new": STR}),
    _cli("remote", "tine remote --json", "The configured remotes after `ls`, `add`, `rm`, "
         "`remove` or `rename`; `action` and `name` are absent for a listing.",
         ["repo", "remotes"], {"repo": STR, "action": {"enum": ["add", "rm", "remove",
         "rename"]}, "name": STR, "remotes": {"type": "object",
         "additionalProperties": _REMOTE}}),
]  # fmt: skip

SCHEMAS: dict[str, dict[str, Any]] = dict(_DEFS)
#: ``command`` value -> schema stem.
COMMAND_SCHEMAS: dict[str, str] = {stem.split("-")[2]: stem for stem, _ in _DEFS}

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
