"""Legacy in-file migration command."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from opentine._artifact_io import read_artifact_json
from opentine._canon import FORMAT_VERSION, _integrity_digest
from opentine._format_v4 import is_v4_artifact, v4_requested, write_format
from opentine.commands.common import BRAND, _find_run, _terminal, console
from opentine.commands.errors import fail, run_not_found
from opentine.commands.flags import refuse_conflict, refuse_unhonoured
from opentine.commands.json import emit
from opentine.commands.json_agent import migrated, wants_json
from opentine.commands.migrate_v4 import V4, cmd_migrate_v4, refuse_v4_only, stored_format
from opentine.core import Run
from opentine.migrations import is_legacy_linear

NEVER_DOWN = "v4 is never rewritten as v2"


def _refuse_ignored_migrate_flags(args: argparse.Namespace) -> None:
    """Refuse destination flags the preview would print over and drop."""
    if args.dry_run:
        # The preview returns before any write, so --save/--in-place were accepted
        # and then discarded: the command exited 0 having written nothing.
        refuse_unhonoured(
            args,
            ("in_place", "save"),
            mode="with --dry-run",
            hint="A dry run only reports what a migration would change; drop --dry-run to write.",
        )
    refuse_conflict(
        args,
        ("in_place", "save"),
        hint="--in-place rewrites the source; --save writes a new file.",
    )


def cmd_migrate(args: argparse.Namespace) -> None:
    if args.to is None:  # 0.26: v4 unless a deprecated legacy writer is chosen
        args.to = V4 if v4_requested() else FORMAT_VERSION
        if args.to == V4 and args.save and not args.dry_run and not args.output:
            args.output, args.save = args.save, None  # the pre-0.26 spelling of -o
    if args.to == V4:
        return cmd_migrate_v4(args)
    refuse_v4_only(args)
    _refuse_ignored_migrate_flags(args)
    path = _find_run(args.run_id)
    if not path:
        run_not_found(args.run_id)
    try:
        raw = read_artifact_json(path)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, RecursionError, ValueError) as exc:
        fail(f"Cannot read {path}: {exc}", cause=exc)
    if is_v4_artifact(raw):
        held, kind = stored_format(path)
        if wants_json(args):
            return emit(migrated(path, held, str(args.to), changed=False, refused=NEVER_DOWN))
        console.print(
            f"{_terminal(path)} is already format v{held} ({kind}); "
            f"nothing to migrate. {NEVER_DOWN}."
        )
        return
    legacy = is_legacy_linear(raw)
    source_version = "0 (legacy 0.1.0)" if legacy else raw.get("format_version", "missing")
    target = args.to if args.to is not None else FORMAT_VERSION
    if target != FORMAT_VERSION:
        fail(f"This build migrates to format v{FORMAT_VERSION} or v4.")
    if not legacy:
        source_result = Run.verify_integrity(path)
        if not source_result.ok and not args.force:
            fail(f"Refusing to migrate: {source_result.reason}. Pass --force.")
    try:
        run = Run.load(path)
    except ValueError as exc:
        fail(f"Migration failed: {exc}", cause=exc)
    if source_version == run.format_version:
        if not wants_json(args):
            shown = f"{_terminal(path.name)} is already at format v{run.format_version}."
            console.print(f"[dim]{shown}[/]")
        # --in-place is satisfied (the source already is at this version), but a
        # --save destination is not: exiting 0 would tell a script that path exists.
        if args.save:
            fail(f"Nothing to migrate; {args.save} was not written.")
        if wants_json(args):
            emit(migrated(path, str(source_version), str(run.format_version), changed=False))
        return
    preview = run.to_dict(redact=True)
    preview["metadata"]["integrity"] = {
        "algorithm": "sha256",
        "digest": _integrity_digest(preview),
    }
    new_digest = preview["metadata"]["integrity"]["digest"]
    old_integrity = (raw.get("metadata") or {}).get("integrity") or {}
    signature_dropped = bool(old_integrity.get("signature"))
    if args.dry_run or (not args.in_place and not args.save):
        if wants_json(args):
            return emit(migrated(path, str(source_version), str(run.format_version), dry_run=True,
                                 digest=new_digest,
                                 signature_dropped=signature_dropped))  # fmt: skip
        console.print(f"[{BRAND}]# Migration preview[/] {_terminal(path.name)}")
        # Both come from the artifact, which may be hostile: escaped like any run text.
        console.print(f"  format_version: {_terminal(source_version)} -> {run.format_version}")
        old_digest = _terminal(str(old_integrity.get("digest", ""))[:12]) or "-"
        console.print(f"  digest: {old_digest} -> {new_digest[:12]}")
        if signature_dropped:
            console.print("  [yellow]signature dropped — re-sign after migrating[/]")
        return
    output = path if args.in_place else Path(args.save)
    if not args.in_place and output.exists() and not args.force:
        fail(f"Refusing to overwrite existing file: {output}. Pass --force.")
    with write_format(FORMAT_VERSION):  # --to 2 is the deprecated legacy writer
        run.save(output)
    ok = Run.verify_integrity(output).ok
    if wants_json(args):
        return emit(migrated(path, str(source_version), str(run.format_version), output=output,
                             signature_dropped=signature_dropped, ok=ok))  # fmt: skip
    badge = "[green]OK[/]" if ok else "[red]FAILED[/]"
    console.print(
        f"[{BRAND}]# Migrated[/] {_terminal(path.name)} v{_terminal(source_version)} "
        f"-> v{run.format_version}"
    )
    console.print(f"[dim]Saved:[/] {_terminal(output)} {badge}", soft_wrap=True)
