"""JSON Schemas for the last leaves that left the fallback ``--json`` wrapper.

Archives, bundles, exports, keys, hooks and other commands that write files:
until then their ``--json`` was ``{"command", "exit_code", "output"}`` with the
human text inside. New ids, so no frozen schema moved.
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import doc, open_, opt, strs

STR: dict[str, Any] = {"type": "string"}
INT: dict[str, Any] = {"type": "integer", "minimum": 0}
NUM: dict[str, Any] = {"type": "number"}
BOOL: dict[str, Any] = {"type": "boolean"}
_OBJ: dict[str, Any] = {"type": "object"}
_REFS: dict[str, Any] = {"type": "object", "additionalProperties": STR}

_WROTE: dict[str, Any] = {"type": "object", "properties": {"path": STR, "document": _OBJ}}


def _enum(*values: str) -> dict[str, Any]:
    return {"enum": list(values)}


def _agents(*states: str) -> dict[str, Any]:
    return {"type": "array", "items": open_(["agent", "state"], {
        "agent": STR, "path": STR, "state": _enum(*states), "reason": STR, "diff": STR,
        "events": strs(), "hooks": _OBJ, "backup": STR, "snippet": STR})}  # fmt: skip


def _cli(name: str, commands: tuple[str, ...], title: str, text: str, required: list[str],
         props: dict[str, Any]) -> tuple[tuple[str, ...], str, dict[str, Any]]:  # fmt: skip
    stem = f"tine-cli-{name}-1"
    return commands, stem, doc(stem, title, text, open_(["command", *required], {
        "command": _enum(*commands), **props}))  # fmt: skip


_SERVE = tuple(f"serve {verb}" for verb in (
    "refs", "delete-ref", "associations", "delete-objects", "purge", "reseal"))  # fmt: skip

_VSA_STATES = ("confirmed", "unsupported", "undetermined", "invalid")

_DEFS = [
    _cli("archive", ("archive",), "tine repo archive create|restore --json",
         "The archive written (`raw_bytes`, `archive_bytes`), or the repository restored "
         "from one (`refs`).", ["action", "path", "objects"],
         {"action": _enum("create", "restore"), "path": STR, "objects": INT,
          "raw_bytes": INT, "archive_bytes": INT, "refs": INT}),
    _cli("actions-sign", ("actions sign",), "tine agent actions RUN --sign --json",
         "The signed action manifest written.", ["run_id", "agent_ref", "signed", "path"],
         {"run_id": STR, "agent_ref": STR, "signed": INT, "path": STR}),
    _cli("branch", ("branch",), "tine branch --json",
         "The branches (`branches`), or the ref created, moved or deleted: `old` is what it "
         "held before.", ["repo"],
         {"repo": STR, "branches": _REFS, "action": _enum("create", "move", "delete"),
          "ref": STR, "run_id": STR, "old": opt(STR)}),
    _cli("config", ("config",), "tine config --json",
         "One setting (`key`, `value`), every repository setting (`config`), or what was "
         "changed (`action`). `trust` names the porcelain file's trusted `digest`.", [],
         {"config": _REFS, "trusted": BOOL, "key": STR, "value": STR, "changed": BOOL,
          "action": _enum("set", "unset", "trust"), "file": STR, "digest": STR}),
    _cli("cost-export", ("cost export",), "tine cost --otlp|--statement --json",
         "The documents written: each names its `path`, or holds the `document` when the "
         "path was `-`.", ["run_id"], {"run_id": STR, "otlp": _WROTE, "statement": _WROTE}),
    _cli("tag", ("tag",), "tine tag --json",
         "A repository's tags by name, one tag set or deleted, or the tags a `.tine` run "
         "carries (a list).", [],
         {"tags": {"anyOf": [_REFS, strs()]}, "repo": STR, "tag": STR, "run_id": STR,
          "action": _enum("delete"), "attestation_id": opt(STR), "short_id": STR,
          "path": STR}),
    _cli("bundle", ("bundle",), "tine bundle ... --json",
         "The report of a `tine bundle` action, which prints the same members without "
         "`command` and `action` when `--json` is not given. `bundle` is the file's digest; "
         "a failed redacted-copy record is `redacted_public.state` `failed` (exit 4).",
         ["action"],
         {"action": _enum("create", "verify", "unbundle", "import", "push", "fetch"),
          "bundle": STR, "bytes": INT, "objects": INT, "pack": {"anyOf": [STR, _OBJ]},
          "refs": _REFS, "verified": BOOL, "transparency": True, "redacted_public": _OBJ,
          "content_unavailable": strs(), "redaction": _OBJ, "updated": _REFS,
          "unchanged": True, "remote": STR, "ref": STR, "commit": opt(STR),
          "pushed": strs()}),
    _cli("compress", ("compress",), "tine repo storage compress --json",
         "How many `.tine` files were rewritten and their total size before and after.",
         ["decompressed", "files", "changed", "bytes_before", "bytes_after"],
         {"decompressed": BOOL, "files": INT, "changed": INT, "bytes_before": INT,
          "bytes_after": INT}),
    _cli("enable", ("enable", "disable"), "tine enable|disable --json",
         "What was done to each agent CLI's hook file; `diff` is the edit under `--dry-run`. "
         "`capture_trusted` false means `tine config --trust` is still needed.",
         ["dry_run", "agents", "ok"],
         {"dry_run": BOOL, "ok": BOOL, "capture_trusted": BOOL, "agents": _agents(
             "enabled", "preview", "refused", "restored", "absent", "unchanged",
             "shims removed (edited since)")}),
    _cli("evidence", ("evidence",), "tine export evidence --json, tine evidence report --json",
         "The evidence folder or report written. `ok` false means a run failed offline "
         "verification (`export` then exits 1).", ["action", "path", "ok"],
         {"action": _enum("export", "report"), "path": STR, "ok": BOOL, "runs": INT,
          "signed": BOOL, "format": _enum("html", "pdf"), "bytes": INT}),
    _cli("export", ("export",), "tine export RUN --json",
         "One exported run: `document` when nothing was named to write it to (a string for "
         "`citation`, which is YAML), else the `output` or `endpoint` it went to. `entire` "
         "and `git-ai` name the git ref or `commits` they wrote.",
         ["format"],
         {"format": STR, "run_id": STR, "document": True, "output": STR, "endpoint": STR,
          "http_status": INT, "spans": INT, "repo": STR, "ref": STR,
          "commits": {"type": "array", "items": open_(["commit"], {"commit": STR})}}),
    _cli("export-html", ("export html",), "tine export html --json",
         "The self-contained page a run was written to.", ["run_id", "path", "bytes"],
         {"run_id": STR, "path": STR, "bytes": INT}),
    _cli("git-push-runs", ("git push-runs",), "tine git push-runs --json",
         "The runs the pre-push hook's command sent, and the ones named by a commit but "
         "not held here. `failed` says why nothing was sent, which does not stop a git push "
         "(exit 0) without `--strict`.", ["remote", "pushed", "missing"],
         {"remote": STR, "pushed": strs(), "missing": strs(), "failed": STR}),
    _cli("hook", ("hook",), "tine hook install|uninstall|status --json",
         "Each agent CLI's hook file and what was done to it. Under `--dry-run` `hooks` is "
         "what would be written; `manual` (hermes) is a snippet to paste.",
         ["action", "agents", "ok"],
         {"action": _enum("install", "uninstall", "status"), "ok": BOOL, "agents": _agents(
             "installed", "not installed", "removed", "unchanged", "preview", "refused",
             "manual")}),
    _cli("keygen", ("keygen",), "tine keygen --json",
         "The generated key: `path` is the file that holds the private half, which is "
         "never part of the JSON.", ["algorithm", "path"],
         {"algorithm": _enum("ed25519", "hmac-sha256"), "path": STR, "public_path": STR,
          "public": STR}),
    _cli("media", ("media",), "tine media image|speech|transcribe --json",
         "One media call: its cost, the files written and, for `transcribe`, the text.",
         ["kind", "provider", "model", "cost", "billing_status", "paths"],
         {"kind": _enum("image", "speech", "transcribe"), "provider": STR, "model": STR,
          "cost": NUM, "billing_status": STR, "paths": strs(), "text": opt(STR)}),
    _cli("migrate", ("migrate",), "tine migrate --json",
         "A `.tine` upgrade. `from` and `to` are format versions (`0` is the unversioned "
         "first layout; `repository` a run stored in one). `changed` false means nothing was "
         "written or would be: the file is already at the target, or `refused` says why it "
         "stays at `from`. `path` is present only when a file was written.",
         ["source", "from", "to", "dry_run", "changed"],
         {"source": STR, "from": STR, "to": STR, "dry_run": BOOL, "changed": BOOL,
          "path": STR, "backup": STR, "digest": STR, "source_signature": STR,
          "signature_dropped": BOOL, "ok": BOOL, "refused": STR}),
    _cli("pack", ("pack",), "tine repo pack --json", "The object pack written.",
         ["path", "bytes"], {"path": STR, "bytes": INT}),
    _cli("plugins-export", ("plugins export",), "tine plugins export --json",
         "The Claude Code plugin written. `duplicate_hook` true means `tine hook install` "
         "also imports each session.", ["path", "files", "duplicate_hook"],
         {"path": STR, "files": INT, "duplicate_hook": BOOL}),
    _cli("reindex", ("reindex",), "tine repo storage reindex --json",
         "The rebuilt run index.", ["path", "runs", "unreadable"],
         {"path": STR, "runs": INT, "unreadable": INT}),
    _cli("remote-login", ("remote login",), "tine remote login --json",
         "Where the token was stored. The token itself is never printed.",
         ["remote", "token_file"], {"remote": STR, "token_file": STR}),
    _cli("serve-admin", _SERVE, "tine serve ACTION --json",
         "An offline maintenance action's result, which is printed without `command` when "
         "`--json` is not given.", ["tenant"],
         {"tenant": STR, "refs": _REFS, "deleted": BOOL, "name": STR,
          "associations": {"type": "array", "items": open_(["oid", "installed_at"], {
              "oid": STR, "installed_at": STR})},
          "action": STR, "dry_run": BOOL, "removed": strs(), "kept": INT, "deferred": INT,
          "retained": strs(), "unreadable": strs(), "rewritten": INT, "unchanged": INT}),
    _cli("serve-check-vsas", ("serve check-vsas",), "tine serve check-vsas --json",
         "Each admission VSA on disk, checked against the server's audit log. `ok` is true "
         "when every record is confirmed. `reason` says why one is not; `ref`, `oid`, `time` "
         "and `policy` are absent when the file does not say them. `signed` is present with "
         "`--output`: the new folder, and the new public key as a gate pins it.",
         ["ok", "path", "counts", "records"],
         {"ok": BOOL, "path": STR,
          "counts": open_([*_VSA_STATES], {state: INT for state in _VSA_STATES}),
          "records": {"type": "array", "items": open_(["file", "state"], {
              "tenant": STR, "file": STR, "state": _enum(*_VSA_STATES), "reason": STR,
              "ref": STR, "oid": STR, "time": STR, "policy": STR})},
          "signed": open_(["path", "written", "kid", "public_key"], {
              "path": STR, "written": INT, "kid": STR, "public_key": STR})}),
    _cli("timestamp", ("timestamp data", "timestamp attach"), "tine trust timestamp --json",
         "`bound` is the string a token must cover. `attach` adds the token's time, the "
         "file it is stored in, and `added` false when it was there already.",
         ["run", "bound"],
         {"run": STR, "bound": STR, "added": BOOL, "path": STR, "gen_time": STR}),
    _cli("trust-policy", ("trust policy",), "tine trust policy --json",
         "A named trust policy, or all of them. `action` is absent for `show` and `list`; "
         "`default` is the default policy's name, or whether NAME is it.", ["default"],
         {"action": _enum("set", "rm", "default"), "name": STR, "policy": _OBJ,
          "policies": _OBJ, "default": {"anyOf": [STR, BOOL, {"type": "null"}]}}),
    _cli("verify-report-token", ("verify-report data", "verify-report attach"),
         "tine trust verify-report data|attach --json",
         "`bound` is the string a token over the signed report must cover.",
         ["path", "bound"], {"path": STR, "bound": STR}),
]  # fmt: skip

SCHEMAS: dict[str, dict[str, Any]] = {stem: schema for _, stem, schema in _DEFS}
#: ``command`` value -> schema stem.
COMMAND_SCHEMAS: dict[str, str] = {name: stem for names, stem, _ in _DEFS for name in names}

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
