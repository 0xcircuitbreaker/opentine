"""``tine lineage import|snapshot|resume-check --from NAME ARCHIVE`` (0.98, experimental).

``import`` maps an optimizer checkpoint's program DB to signed variant and
selection records (:mod:`opentine._evolve_import`); ``snapshot`` signs the DB
at a checkpoint with a pinned non-optimizer ``runner`` key; ``resume-check``
recomputes the DB and exits 1 unless it equals its trusted signed snapshot
(:mod:`opentine._evolve_snapshot`). NAME is a built-in adapter (``openevolve``,
``shinka``, ``dgm``) or an allowed ``lineage`` plugin (:mod:`opentine._evolve_adapters`).
"""

from __future__ import annotations

import argparse
from pathlib import Path

COMMANDS = ("import", "snapshot", "resume-check")


def add_evolve_parsers(actions: argparse._SubParsersAction) -> None:
    imp = actions.add_parser("import", help="Map an optimizer checkpoint to lineage records")
    snap = actions.add_parser("snapshot", help="Sign an optimizer checkpoint's program DB")
    check = actions.add_parser("resume-check", help="Refuse an altered optimizer checkpoint")
    for parser in (imp, snap, check):
        parser.add_argument("archive", metavar="CHECKPOINT",
                            help="The checkpoint: a directory, zip or tar")  # fmt: skip
        parser.add_argument(
            "--from",
            dest="adapter",
            required=True,
            metavar="NAME",
            help="openevolve, shinka, dgm, or an allowed lineage plugin",
        )
        parser.add_argument("--repo", default=".", metavar="PATH", help="v3 repository")
        parser.add_argument("--dir", metavar="DIR", help="Lineage folder (REPO/.tine/lineage)")
        parser.add_argument("--json", action="store_true", help="Machine-readable output")
    for parser in (imp, snap, check):
        parser.add_argument("--run", required=True, metavar="RUN", help="The optimizer run")
    for parser in (imp, snap):
        parser.add_argument("--key", metavar="KEY", help="Ed25519 private key that signs")
        parser.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
    imp.add_argument("--loop", metavar="LOOP", help="The loop id")


def _folder(args: argparse.Namespace) -> Path:
    from opentine._lineage import FOLDER

    return Path(args.dir) if args.dir else Path(args.repo) / FOLDER


def _key(args: argparse.Namespace):
    from opentine._cli_errors import USAGE, error
    from opentine._signing_keys import ed25519_private_from_file

    if not args.key:
        raise error(f"lineage {args.lineage_command} needs --key: it signs with an Ed25519 key",
                    USAGE, prefix="lineage: ")  # fmt: skip
    return ed25519_private_from_file(args.key, signer=False)


def body(args: argparse.Namespace) -> dict:
    from opentine._evolve_adapters import program_db

    db = program_db(args.adapter, Path(args.archive))
    repo = Path(args.repo)
    if args.lineage_command == "resume-check":
        from opentine._evolve_snapshot import resume_check

        return resume_check(db, _folder(args), repo, args.run)
    if args.lineage_command == "snapshot":
        from opentine._evolve_snapshot import sign

        return sign(_key(args), db, run=args.run, folder=_folder(args), repo_path=repo,
                    at=args.at)  # fmt: skip
    from opentine._evolve_import import import_db

    return import_db(_key(args), db, run=args.run, folder=_folder(args), repo_path=repo,
                     loop=args.loop, at=args.at)  # fmt: skip


def text(row: dict) -> str:
    head = f"{row['framework']} {row['checkpoint']} ({row['programs']} programs)"
    if "variants" in row:
        lines = [f"IMPORTED {head}: {len(row['variants'])} variants, {row['rejected']} "
                 f"rejected, {len(row['selections'])} selection records"]  # fmt: skip
        if row["snapshot"]:
            lines.append(f"  matches signed snapshot {row['snapshot']}")
        return "\n".join(lines)
    if "findings" not in row:
        return f"SNAPSHOT {row['snapshot']} {head} signed by {row['signer']} {row['record']}"
    lines = [f"{'RESUMABLE' if row['ok'] else 'REFUSED'} {head} {row['db_sha256']}"]
    lines += [f"  {f['code']}{' ' + f['program'] if f['program'] else ''}: {f['detail']}"
              for f in row["findings"]]  # fmt: skip
    return "\n".join(lines)


__all__ = ["COMMANDS", "add_evolve_parsers", "body", "text"]
