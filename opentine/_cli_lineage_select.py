"""``tine lineage select`` and ``tine lineage bisect`` (0.92).

``select`` signs a selection record (:mod:`opentine._lineage_selection`): every
candidate considered, accepted and rejected, and the cascade stages that decided,
from a JSON file read through :mod:`opentine._json_shallow`. ``bisect`` names the
first variant on the path from GOOD to BAD whose metric regressed
(:mod:`opentine._lineage_bisect`) and exits 1 when a record or eval on the path
is missing (fail closed). ``import``, ``snapshot`` and ``resume-check`` (0.98)
are :mod:`opentine._cli_lineage_evolve`.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from opentine._cli_lineage_evolve import COMMANDS as EVOLVE
from opentine._cli_lineage_evolve import add_evolve_parsers
from opentine._lineage import MAX_BYTES, MAX_FILES

COMMANDS = ("select", "bisect", *EVOLVE)


def add_select_parsers(actions: argparse._SubParsersAction) -> None:
    select = actions.add_parser("select", help="Sign a selection record: all candidates")
    bisect = actions.add_parser("bisect", help="First variant where a metric regressed")
    for parser in (select, bisect):
        parser.add_argument("--repo", default=".", metavar="PATH", help="v3 repository")
        parser.add_argument("--dir", metavar="DIR", help="Lineage folder (REPO/.tine/lineage)")
        parser.add_argument("--json", action="store_true", help="Machine-readable output")
    select.add_argument("--run", required=True, metavar="RUN", help="The selection run")
    select.add_argument("--key", metavar="KEY", help="Ed25519 private key that signs")
    select.add_argument("--candidates", required=True, metavar="FILE",
                        help="JSON {candidates, stages, rejects_segment}")  # fmt: skip
    select.add_argument("--parent", action="append", default=[], metavar="VARIANT",
                        help="A parent variant of the generation; repeatable")  # fmt: skip
    select.add_argument("--plan", metavar="FILE", help="The eval plan the selection is under")
    select.add_argument("--selector-artifact", metavar="DIGEST",
                        help="The selector artifact's sha256: digest")  # fmt: skip
    select.add_argument("--generation", metavar="TEXT", help="Generation tag")
    select.add_argument("--loop", metavar="LOOP", help="The loop id")
    select.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
    bisect.add_argument("good", help="A variant known good (sha256:HEX)")
    bisect.add_argument("bad", help="A descendant variant known bad (sha256:HEX)")
    bisect.add_argument("--metric", choices=("pass_rate", "score"), default="pass_rate",
                        help="The metric over each variant's recorded evals")  # fmt: skip
    bisect.add_argument("--tolerance", default="0", metavar="DECIMAL",
                        help="Regressed when value < GOOD's value - DECIMAL")  # fmt: skip
    bisect.add_argument("--promotion-policy", metavar="TOML",
                        help="Also pin eval signers to this policy's eval_signers")  # fmt: skip
    bisect.add_argument("--max-files", type=int, default=MAX_FILES, metavar="N",
                        help=f"Refuse a lineage folder over N files ({MAX_FILES})")  # fmt: skip
    bisect.add_argument("--max-bytes", type=int, default=MAX_BYTES, metavar="N",
                        help=f"Refuse a lineage folder over N bytes ({MAX_BYTES})")  # fmt: skip
    add_evolve_parsers(actions)  # 0.98: tine lineage import|snapshot|resume-check


def _folder(args: argparse.Namespace) -> Path:
    from opentine._lineage import FOLDER

    return Path(args.dir) if args.dir else Path(args.repo) / FOLDER


def _select(args: argparse.Namespace) -> dict:
    from opentine import _json_shallow
    from opentine._cli_errors import USAGE, error
    from opentine._lineage import read_folder
    from opentine._lineage_selection import in_log_order, opened, record
    from opentine._promote_selection import rule_changes
    from opentine._signing_keys import ed25519_private_from_file

    if not args.key:
        raise error("lineage select needs --key: a record is signed with an Ed25519 key",
                    USAGE, prefix="lineage: ")  # fmt: skip
    key = ed25519_private_from_file(args.key, signer=False)
    body = _json_shallow.loads(Path(args.candidates).read_bytes(),
                               object_pairs_hook=_json_shallow.unique_pairs)  # fmt: skip
    plan = None
    if args.plan:
        from opentine import _eval_plan as plans

        plan = plans.file_sha256(plans.load(Path(args.plan)))
    row = record(key, run=args.run, body=body, store=_folder(args), parents=args.parent,
                 generation=args.generation, loop=args.loop, plan_sha256=plan,
                 selector_artifact=args.selector_artifact, repo_path=Path(args.repo),
                 at=args.at)  # fmt: skip
    loop = args.loop
    mine = [r for r in opened(read_folder(_folder(args))) if r["claim"]["loop"] == loop]
    mine = in_log_order(mine, Path(args.repo) / ".tine")
    advisories = [a for a in rule_changes(mine) if row["selection"][:12] in a["detail"]]
    return {"ok": True, **row, "plan_sha256": plan, "advisories": advisories}


def _bisect(args: argparse.Namespace) -> dict:
    from opentine._cli_lineage import trust
    from opentine._lineage import read_folder
    from opentine._lineage_bisect import bisect

    files = read_folder(_folder(args), max_files=args.max_files, max_bytes=args.max_bytes)
    return bisect(files, args.good, args.bad, metric=args.metric, tolerance=args.tolerance,
                  trust=trust(args))  # fmt: skip


def body(args: argparse.Namespace) -> dict:
    if args.lineage_command in EVOLVE:  # 0.98
        from opentine._cli_lineage_evolve import body as evolve

        return evolve(args)
    return _select(args) if args.lineage_command == "select" else _bisect(args)


def text(row: dict) -> str:
    if "db_sha256" in row or "snapshot" in row:  # 0.98: import, snapshot, resume-check
        from opentine._cli_lineage_evolve import text as evolve

        return evolve(row)
    if "selection" in row:
        lines = [f"SELECTED {row['selection']} {row['candidates']} candidates "
                 f"({row['rejected']} rejected) {row['record']}"]  # fmt: skip
        lines += [f"  {a['code']}: {a['detail']}" for a in row["advisories"]]
        return "\n".join(lines)
    head = ("REFUSED" if not row["ok"] else
            f"FIRST REGRESSED {row['first_regressed']}" if row["first_regressed"]
            else "NO REGRESSION")  # fmt: skip
    lines = [f"{head} ({row['metric']}, {len(row['path'])} variants on the path)"]
    lines += [f"  {p['variant']} {p['value']}{' regressed' if p['regressed'] else ''}"
              for p in row["path"]]  # fmt: skip
    lines += [f"  {f['code']} {f['variant']}: {f['detail']}" for f in row["findings"]]
    return "\n".join(lines)


__all__ = ["COMMANDS", "add_select_parsers", "body", "text"]
