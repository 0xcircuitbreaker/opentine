"""Git-style ref verbs over a v3 repository: remote, branch, tag, reflog, reset, config.

Porcelain over the store: refs move by compare-and-swap, deletions lock and log
(``_ref_delete``), signed tags are ``tine-attest/1`` checked like ``repo-verify``.
"""

from __future__ import annotations

import argparse
import re
from typing import Any

from opentine import _porcelain_config as porcelain
from opentine._key_lifecycle_verify import windows
from opentine._ref_delete import delete_ref
from opentine._repo_cli_keys import verification_keys, verification_pins
from opentine._repo_cli_render import _short_oid
from opentine._repo_cli_verify import _row
from opentine._repo_cli_write import _attest, _run_oid
from opentine.commands import git_settings
from opentine.commands.common import _terminal
from opentine.commands.errors import note
from opentine.commands.json import emit
from opentine.commands.json_agent import remote_payload, reset_payload, say
from opentine.commands.json_agent import wants_json as _json
from opentine.commands.remote_login import cmd_remote_login
from opentine.repo import Repo
from opentine.repository._http import split_remote
from opentine.repository._protected_refs import refuse_protected
from opentine.repository._reflog import read_reflog
from opentine.repository._refs import normalize_ref

PROTECTED_BRANCHES = frozenset({"heads/main"})


# -- remote ---------------------------------------------------------------------


def cmd_remote(args: argparse.Namespace, console) -> None:
    if args.remote_action == "login":  # 0.46: device-code OIDC (_cli_remote_login)
        return cmd_remote_login(args, console)
    repo = Repo.open(args.repo)
    settings = porcelain.load(repo.path)
    remotes = settings["remotes"]
    action = args.remote_action or "ls"
    if action == "add":
        name = porcelain.check_remote_name(args.name)
        if name in remotes:
            raise ValueError(f"remote {name!r} already exists; `tine remote remove {name}` first")
        entry: dict[str, Any] = {"url": porcelain.check_url(args.url)}
        for field in ("tenant", "token_file", "project"):  # a token's *path*, read at use
            if getattr(args, field, None):  # project: 0.46.1, pins the remote's project_id
                entry[field] = getattr(args, field)
        if "tenant" in entry or "/v1/tenants/" in args.url:
            split_remote(args.url, entry.get("tenant"))  # a bad tenant is refused now, not at use
        else:
            note("this remote names no tenant: add it with --tenant TENANT or as "
                 "https://HOST/v1/tenants/TENANT, or pass --tenant each time")  # fmt: skip
        remotes[name] = entry
    elif action == "remove":  # `remote rm` was removed in 0.99.16
        if remotes.pop(args.name, None) is None:
            raise KeyError(f"no such remote: {args.name}")
    elif action == "rename":
        new = porcelain.check_remote_name(args.new_name)
        if args.name not in remotes:
            raise KeyError(f"no such remote: {args.name}")
        if new in remotes:
            raise ValueError(f"remote {new!r} already exists")
        remotes[new] = remotes.pop(args.name)
    else:
        if _json(args):
            emit({"command": "remote", "repo": str(repo.path), "remotes": remotes})
            return
        for name, entry in sorted(remotes.items()):
            console.print(f"{_terminal(name)}\t{_terminal(entry['url'])}", highlight=False)
        return
    porcelain.save(repo.path, settings)
    text = f"remote {action}: {_terminal(args.name)}"
    say(args, console, text, remote_payload(repo, action, args.name, remotes))


# -- branch -----------------------------------------------------------------------


def _branch_ref(name: str) -> str:
    name = name.removeprefix("refs/")
    full = name.split("/", 1)[0] in _SPACES if "/" in name else False
    return normalize_ref(name if full or _OWN.fullmatch(name) else f"heads/{name}")


_OWN = re.compile(r"runs/[0-9a-f]{64}")  # an imported run; `runs/x` is still a branch name
_SPACES = frozenset({"heads", "experiments"})


def cmd_branch(args: argparse.Namespace, console) -> None:
    repo = Repo.open(args.repo)
    refs = repo.list_refs()
    if args.delete:
        ref = _branch_ref(args.delete)
        if ref in PROTECTED_BRANCHES and not args.force:
            raise ValueError(f"refusing to delete {ref} without --force")
        current = refs.get(ref)
        if current is None:
            raise KeyError(f"no such branch: {ref}")
        delete_ref(repo.path, ref, current, actor="branch -d")
        text = f"Deleted {_terminal(ref)} (was {_short_oid(current)})"
        done = {"command": "branch", "repo": str(repo.path), "action": "delete"}
        return say(args, console, text, {**done, "ref": ref, "old": current})
    if args.name:
        ref = _branch_ref(args.name)
        target = _run_oid(repo, args.start or "heads/main")
        current = refs.get(ref)
        if current is not None and not args.force:
            raise ValueError(f"{ref} already exists; use --force to move it")
        repo.update_ref(ref, target, expected_old=current, actor="branch")
        text = f"{'Moved' if current else 'Created'} {_terminal(ref)} -> {_short_oid(target)}"
        done = {"command": "branch", "repo": str(repo.path), "ref": ref, "run_id": target}
        action = "move" if current else "create"
        return say(args, console, text, {**done, "action": action, "old": current})
    spaces = ("heads/", "runs/", "experiments/", "remotes/") if args.all else ("heads/",)
    shown = {name: oid for name, oid in sorted(refs.items()) if name.startswith(spaces)}
    if _json(args):
        emit({"command": "branch", "repo": str(repo.path), "branches": shown})
        return
    for name, oid in shown.items():
        console.print(f"{_terminal(name)}\t{_short_oid(oid)}", highlight=False)


# -- tags ---------------------------------------------------------------------------


def cmd_tag_v3(args: argparse.Namespace, console) -> None:
    repo = Repo.open(args.repo)
    refs = repo.list_refs()
    if args.delete:
        ref = normalize_ref(f"tags/{args.delete}")
        if ref not in refs:
            raise KeyError(f"no such tag: {args.delete}")
        delete_ref(repo.path, ref, refs[ref], actor="tag -d")
        done = {"command": "tag", "action": "delete", "tag": args.delete, "run_id": refs[ref]}
        return say(args, console, f"Deleted tag {_terminal(args.delete)}", done)
    if not args.name or args.list:
        tags = {name[5:]: oid for name, oid in sorted(refs.items()) if name.startswith("tags/")}
        if _json(args):
            emit({"command": "tag", "repo": str(repo.path), "tags": tags})
            return
        for name, oid in tags.items():
            console.print(f"{_terminal(name)}\t{_short_oid(oid)}", highlight=False)
        return
    ref = normalize_ref(f"tags/{args.name}")
    target = _run_oid(repo, args.target or "heads/main")
    current = refs.get(ref)
    if current is not None and not args.force:
        raise ValueError(f"tag {args.name} already exists; use --force to move it")
    attestation = None
    if args.sign:
        claim = {"kind": "tag", "tag": args.name, "run": target}
        if args.message:
            claim["message"] = args.message
        _, attestation, block = _attest(repo, args, target, claim, args.signer or "tag")
        if block is None:
            raise ValueError("-s needs a signing key (--key-file/--ed25519-key-file/--key-env)")
    repo.update_ref(ref, target, expected_old=current, actor="tag")
    if _json(args):
        emit({"command": "tag", "tag": args.name, "run_id": target, "attestation_id": attestation})
        return
    signed = " (signed)" if attestation else ""
    console.print(f"Tagged {_short_oid(target)} as {_terminal(args.name)}{signed}")


def cmd_verify_tag(args: argparse.Namespace, console) -> None:
    repo = Repo.open(args.repo)
    target = repo.read_ref(normalize_ref(f"tags/{args.name}"))
    if target is None:
        raise KeyError(f"no such tag: {args.name}")
    keys, pins, held = verification_keys(args), verification_pins(args), windows(args)
    rows = []
    for oid in repo.attestations_for(target):
        claim = repo.get(oid).payload().get("claim")
        if isinstance(claim, dict) and claim.get("kind") == "tag" and claim.get("tag") == args.name:
            if claim.get("run") == target:
                rows.append(_row(repo, oid, keys, pins, held))
    ok = any(row["ok"] for row in rows)
    if _json(args):
        emit({"command": "verify-tag", "tag": args.name, "run_id": target, "ok": ok, "rows": rows})
    else:
        for row in rows:
            console.print(f"{_terminal(row['state'])} {_short_oid(row['attestation_id'])}")
        console.print(f"tag {_terminal(args.name)}: {'verified' if ok else 'NOT verified'}")
    if not ok:
        raise SystemExit(1)


# -- reflog / reset / config -----------------------------------------------------------


def cmd_reflog(args: argparse.Namespace, console) -> None:
    repo = Repo.open(args.repo)
    ref = normalize_ref(args.ref)
    rows = read_reflog(repo.path, ref, limit=args.limit)
    if _json(args):
        emit({"command": "reflog", "ref": ref, "entries": rows})
        return
    for index, row in enumerate(rows):
        new = _short_oid(row["new"]) if row.get("new") else "(deleted)"
        actor = _terminal(row.get("actor", ""))
        console.print(f"{ref}@{{{index}}} {new} {actor}", highlight=False)


def cmd_reset(args: argparse.Namespace, console) -> None:
    repo = Repo.open(args.repo)
    ref = normalize_ref(args.ref)
    refuse_protected(ref)
    target = _run_oid(repo, args.target)
    expected = args.expect if args.expect is not None else repo.read_ref(ref)
    repo.update_ref(ref, target, expected_old=expected, actor="reset")
    text = f"{_terminal(ref)} -> {_short_oid(target)}"
    say(args, console, text, reset_payload(repo, ref, expected, target))


def cmd_config(args: argparse.Namespace, console) -> None:
    git_settings.config(args, console)


__all__ = [
    "cmd_branch",
    "cmd_config",
    "cmd_reflog",
    "cmd_remote",
    "cmd_reset",
    "cmd_tag_v3",
    "cmd_verify_tag",
]
