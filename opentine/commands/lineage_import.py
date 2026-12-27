"""``tine lineage import|checkpoint|snapshot|resume-check --from NAME SOURCE`` (0.98, experimental).

Archive adapters (openevolve, shinka, dgm, ``lineage`` plugins) go to
:mod:`opentine.commands.lineage_evolve`; run-directory adapters (gepa, dspy,
``optimizer`` plugins) are handled here.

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
VERBS = ("import", "checkpoint", "snapshot", "resume-check")
_HELPS = (
    "Map an optimizer run or archive to lineage and selection records (experimental)",
    "Sign and hold a snapshot of a run directory's saved state (experimental)",
    "Sign an archive checkpoint's program DB with a runner key (experimental)",
    "Refuse an altered checkpoint before the optimizer resumes (experimental)",
)
_RUN_DIR_ONLY = {"label": "--label", "checkpoint": "--checkpoint", "signer": "--signer"}


def add_import_parsers(actions: argparse._SubParsersAction) -> None:
    for verb, text in zip(VERBS, _HELPS, strict=True):
        parser = actions.add_parser(verb, help=text)
        parser.add_argument("source", metavar="SOURCE",
                            help="A run directory (gepa, dspy) or an archive: directory, "
                            "zip or tar (openevolve, shinka, dgm)")  # fmt: skip
        parser.add_argument(
            "--from",
            dest="adapter",
            required=True,
            metavar="NAME",
            help="openevolve, shinka, dgm, gepa, dspy, or an allowed plugin",
        )
        parser.add_argument("--run", required=True, metavar="RUN", help="The optimizer run")
        parser.add_argument("--repo", default=".", metavar="PATH", help="v3 repository")
        parser.add_argument("--json", action="store_true", help="Machine-readable output")
        parser.add_argument("--dir", metavar="DIR", help="Lineage folder (REPO/.tine/lineage)")
        if verb != "resume-check":
            parser.add_argument("--key", metavar="KEY", help="Ed25519 private key that signs")
            parser.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
        if verb == "import":
            parser.add_argument("--loop", metavar="LOOP", help="The loop id")
        elif verb == "checkpoint":
            parser.add_argument("--label", metavar="TEXT", help="A label, e.g. iteration 40")
        elif verb == "resume-check":
            parser.add_argument(
                "--checkpoint",
                metavar="ATTESTATION",
                help="Run directories: also require this checkpoint to be the newest",
            )
            parser.add_argument("--signer", metavar="FPR",
                                help="Run directories: require the chain's signer")  # fmt: skip


def archive_family(name: str) -> bool:
    """Whether adapter *name* reads archives (``lineage`` kind) rather than run directories."""
    from opentine._evolve_adapters import BUILTIN as ARCHIVE
    from opentine._optimizer_adapters import BUILTIN as RUN_DIR

    if name in ARCHIVE or name in RUN_DIR:
        return name in ARCHIVE
    from opentine import _plugins_allow

    return any(e["kind"] == "lineage" and e["name"] == name for e in _plugins_allow.load())


def _usage(args: argparse.Namespace, archive: bool) -> None:
    from opentine.commands.errors import USAGE, error

    verb = args.lineage_command
    wrong = {"checkpoint": True, "snapshot": False}.get(verb)
    if wrong is archive:
        other = "snapshot" if archive else "checkpoint"
        raise error(f"lineage {verb} does not take --from {args.adapter}: use lineage {other}",
                    USAGE, prefix="lineage: ")  # fmt: skip
    for dest, flag in _RUN_DIR_ONLY.items():
        if archive and getattr(args, dest, None) is not None:
            raise error(f"{flag} applies to run-directory adapters only", USAGE, prefix="lineage: ")
    if not archive and verb != "import" and args.dir:
        raise error("--dir applies to import and archive adapters only", USAGE, prefix="lineage: ")


def _key(args: argparse.Namespace) -> Any:
    from opentine._signing_keys import ed25519_private_from_file
    from opentine.commands.errors import USAGE, error

    if not args.key:
        raise error(f"lineage {args.lineage_command} needs --key-file: records are signed with an "
                    "Ed25519 key", USAGE, prefix="lineage: ")  # fmt: skip
    return ed25519_private_from_file(args.key, signer=False)


def body(args: argparse.Namespace) -> dict[str, Any]:
    from opentine import _lineage_checkpoint as ckpt
    from opentine._lineage import FOLDER
    from opentine._lineage_import import ImportRefused, run_import

    repo, run_dir = Path(args.repo), Path(args.source)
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
    from opentine._key_store import PassphraseUnavailable
    from opentine._signing_keys import SignatureError
    from opentine.commands.common import _terminal, console
    from opentine.commands.errors import error
    from opentine.commands.json import emit

    archive = archive_family(args.adapter)
    _usage(args, archive)
    try:
        if archive:
            from opentine.commands.lineage_evolve import body as archive_body

            row = archive_body(args)
        else:
            row = body(args)
    except (PassphraseUnavailable, SignatureError, OSError, ValueError, KeyError) as exc:
        raise error(exc, prefix="lineage: ") from exc
    verb = args.lineage_command
    if archive:
        from opentine.commands.lineage_evolve import text as archive_text

        schema, shown = "tine-cli-lineage/1", archive_text(row)
        out = {"command": f"lineage {verb}", "schema": schema, **row}
    else:
        shown = text(verb, row)
        out = {"command": f"lineage {verb}", "schema": SCHEMA, "experimental": True, **row}
    if args.json:
        emit(out)
    else:
        console.print(_terminal(shown), markup=False)
    if not row["ok"]:
        raise SystemExit(1)


__all__ = ["SCHEMA", "VERBS", "add_import_parsers", "archive_family", "body", "cmd_import", "text"]
