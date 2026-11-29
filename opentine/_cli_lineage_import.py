"""``tine lineage import|checkpoint|resume-check --from NAME RUN_DIR`` (0.98, experimental).

``import`` maps an optimizer run directory to lineage variants, one RSI-11
selection record and a held import record (:mod:`opentine._lineage_import`);
``checkpoint`` signs and holds a snapshot of the run's saved state and
``resume-check`` compares the directory with the newest one before the
framework resumes (:mod:`opentine._lineage_checkpoint`). Each exits 1 when it
refuses, with ``lineage.*`` or ``resume.*`` findings (command-level codes).
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

SCHEMA = "tine-cli-lineage-import/1"
VERBS = ("import", "checkpoint", "resume-check")


def add_import_parsers(actions: argparse._SubParsersAction) -> None:
    helps = (
        "Map an optimizer run to lineage and selection records (experimental)",
        "Sign and hold a snapshot of an optimizer's saved state (experimental)",
        "Refuse an altered checkpoint before the optimizer resumes (experimental)",
    )
    for verb, text in zip(VERBS, helps, strict=True):
        parser = actions.add_parser(verb, help=text)
        parser.add_argument("run_dir", metavar="RUN_DIR", help="The framework's run directory")
        parser.add_argument(
            "--from",
            dest="adapter",
            required=True,
            metavar="NAME",
            help="Adapter: gepa, dspy, or an allowed optimizer plugin",
        )
        parser.add_argument("--run", required=True, metavar="RUN", help="The optimizer run")
        parser.add_argument("--repo", default=".", metavar="PATH", help="v3 repository")
        parser.add_argument("--json", action="store_true", help="Machine-readable output")
        if verb != "resume-check":
            parser.add_argument("--key", metavar="KEY", help="Ed25519 private key that signs")
            parser.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
        if verb == "import":
            parser.add_argument("--dir", metavar="DIR", help="Lineage folder (REPO/.tine/lineage)")
            parser.add_argument("--loop", metavar="LOOP", help="The loop id")
        elif verb == "checkpoint":
            parser.add_argument("--label", metavar="TEXT", help="A label, e.g. iteration 40")
        else:
            parser.add_argument(
                "--checkpoint",
                metavar="ATTESTATION",
                help="Also require this checkpoint to be the newest",
            )
            parser.add_argument("--signer", metavar="FPR",
                                help="Also require the checkpoint chain's signer")  # fmt: skip


def _key(args: argparse.Namespace) -> Any:
    from opentine._cli_errors import USAGE, error
    from opentine._signing_keys import ed25519_private_from_file

    if not args.key:
        raise error(f"lineage {args.lineage_command} needs --key: records are signed with an "
                    "Ed25519 key", USAGE, prefix="lineage: ")  # fmt: skip
    return ed25519_private_from_file(args.key, signer=False)


def body(args: argparse.Namespace) -> dict[str, Any]:
    from opentine import _lineage_checkpoint as ckpt
    from opentine._lineage import FOLDER
    from opentine._lineage_import import ImportRefused, run_import

    repo, run_dir = Path(args.repo), Path(args.run_dir)
    verb = args.lineage_command
    try:
        if verb == "import":
            store = Path(args.dir) if args.dir else repo / FOLDER
            return run_import(repo, _key(args), adapter_name=args.adapter, run_dir=run_dir,
                              run=args.run, store=store, loop=args.loop, at=args.at)  # fmt: skip
        if verb == "checkpoint":
            return ckpt.take(repo, _key(args), adapter_name=args.adapter, run_dir=run_dir,
                             run=args.run, label=args.label, at=args.at)  # fmt: skip
    except ImportRefused as exc:
        return {"ok": False, "findings": exc.findings}
    except ckpt.CheckpointError as exc:
        code, _, detail = str(exc).partition(": ")
        return {"ok": False, "findings": [{"code": code, "detail": detail}]}
    return ckpt.resume_check(repo, adapter_name=args.adapter, run_dir=run_dir, run=args.run,
                             expect=args.checkpoint, signer=args.signer)  # fmt: skip


def text(verb: str, row: dict[str, Any]) -> str:
    if not row["ok"]:
        head = "STALE" if verb == "resume-check" else "REFUSED"
        lines = [f"{head} {row.get('checkpoint') or ''}".rstrip()]
    elif verb == "import":
        word = "ALREADY IMPORTED" if row["duplicate"] else "IMPORTED"
        lines = [
            f"{word} {row['import']} {row['variants']} variants, {row['candidates']} "
            f"candidates ({row['rejected']} rejected); selection {row['selection']}"
        ]
    elif verb == "checkpoint":
        lines = [f"CHECKPOINT {row['checkpoint']} seq {row['seq']} ({row['files']} files)"]
    else:
        lines = [f"RESUMABLE {row['checkpoint']} seq {row['seq']} ({row['files']} files)"]
    lines += [f"  {f['code']}: {f['detail']}" for f in row.get("findings", [])]
    lines += [f"  {a['code']}: {a['detail']}" for a in row.get("advisories", [])]
    return "\n".join(lines)


def cmd_import(args: argparse.Namespace) -> None:
    from opentine._cli_common import _terminal, console
    from opentine._cli_errors import error
    from opentine._cli_json import emit
    from opentine._key_store import PassphraseUnavailable
    from opentine._signing_keys import SignatureError

    try:
        row = body(args)
    except (PassphraseUnavailable, SignatureError, OSError, ValueError, KeyError) as exc:
        raise error(exc, prefix="lineage: ") from exc
    verb = args.lineage_command
    if args.json:
        emit({"command": f"lineage {verb}", "schema": SCHEMA, "experimental": True, **row})
    else:
        console.print(_terminal(text(verb, row)), markup=False)
    if not row["ok"]:
        raise SystemExit(1)


__all__ = ["SCHEMA", "VERBS", "add_import_parsers", "body", "cmd_import", "text"]
