"""``tine safety case`` and ``tine safety threshold`` (0.96).

Safety cases, thresholds and continue decisions.

``case create --file CASE.json --key-file K`` signs a case document
(:mod:`opentine._case`); ``case verify CASE [--now TIME]`` re-checks it offline
and exits 1 when it is invalid; ``case list`` lists the case records;
``case continue CASE --key-file K [--requester FPR]`` signs a k-of-n continue
decision for the case's lineage and generation, and ``case decisions CASE``
counts them, exiting 1 below the quorum (:mod:`opentine._continue_decision`).
``threshold add ID --revision N --framework F --version V --tier T --eval E
--metric M --op OP --value X --key-file K`` signs a registry entry, ``threshold
determine ID --variant D --lineage L --generation N --observed X [--evidence
REC...] --key-file K`` a determination, and ``threshold list [ID]`` lists both
(:mod:`opentine._threshold`). ``--json`` prints ``tine-cli-case/1`` /
``tine-cli-threshold/1``. Times are injected with ``--now`` / ``--at``.
"""

from __future__ import annotations

import argparse
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

CASE, THRESHOLD = "tine-cli-case/1", "tine-cli-threshold/1"


def _common(parser: argparse.ArgumentParser, signs: bool, clock: bool = False) -> None:
    parser.add_argument("--repo", default=".", metavar="PATH", help="Repository")
    parser.add_argument("--json", action="store_true", help="Print a JSON object")
    if signs:
        parser.add_argument("--key", required=True, metavar="KEY", help="Ed25519 private key")
    if signs or clock:
        parser.add_argument("--now", "--at", dest="now", metavar="TIME",
                            help="YYYY-MM-DDTHH:MM:SSZ (default: now)")  # fmt: skip
    if clock:
        parser.add_argument("--lineage-dir", metavar="DIR", help="Lineage folder")


def add_case_parsers(subparsers: argparse._SubParsersAction) -> None:
    from opentine._threshold import OPS

    case = subparsers.add_parser("case", help="Signed safety cases with defeaters")
    verbs = case.add_subparsers(dest="case_command", required=True)
    create = verbs.add_parser("create", help="Sign a claims-arguments-evidence document")
    create.add_argument("--file", required=True, metavar="CASE.json", help="The case document")
    check = verbs.add_parser("verify", help="Re-check every leaf and defeater offline")
    listing = verbs.add_parser("list", help="The case records")
    cont = verbs.add_parser("continue", help="Sign a continue decision for a case")
    cont.add_argument("--requester", metavar="FPR", help="The requesting (optimizer) key")
    count = verbs.add_parser("decisions", help="Count the continue decisions of a case")
    for verb in (check, cont, count):
        verb.add_argument("case", metavar="CASE", help="The case record (attestation:...)")
    _common(create, True), _common(check, False, True), _common(listing, False)
    _common(cont, True, False), _common(count, False, True)
    cont.add_argument("--lineage-dir", metavar="DIR", help="Lineage folder")
    th = subparsers.add_parser("threshold", help="Threshold registry and determinations")
    tverbs = th.add_subparsers(dest="threshold_command", required=True)
    add = tverbs.add_parser("add", help="Sign a registry entry (a pinned policy key)")
    det = tverbs.add_parser("determine", help="Sign a determination for one variant")
    tlist = tverbs.add_parser("list", help="Registry entries and determinations")
    for verb in (add, det):
        verb.add_argument("threshold", metavar="ID", help="Threshold id")
    tlist.add_argument("threshold", nargs="?", metavar="ID", help="Only this threshold")
    add.add_argument("--revision", type=int, required=True, metavar="N", help="1, 2, ...")
    for name in ("framework", "version", "tier", "eval", "metric", "value"):
        add.add_argument(f"--{name}", required=True, metavar="TEXT", help=f"The {name}")
    add.add_argument("--op", required=True, choices=OPS, help="How observed meets the limit")
    det.add_argument("--variant", required=True, metavar="DIGEST", help="sha256: variant")
    det.add_argument("--lineage", required=True, metavar="LOOP", help="The lineage")
    det.add_argument("--generation", type=int, required=True, metavar="N",
                     help="The variant's generation in the lineage, from 0")  # fmt: skip
    det.add_argument("--observed", required=True, metavar="DECIMAL", help="Observed value")
    det.add_argument("--evidence", action="append", default=[], metavar="REC",
                     help="A record behind the observation (repeatable)")  # fmt: skip
    _common(add, True), _common(det, True), _common(tlist, False)


def _now(args: argparse.Namespace) -> float:
    from datetime import datetime

    text = getattr(args, "now", None)
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() if text else time.time()


def _folders(args: argparse.Namespace) -> tuple[Path, Path]:
    from opentine._lineage import FOLDER

    root = Path(args.repo)
    return root, Path(args.lineage_dir) if getattr(args, "lineage_dir", None) else root / FOLDER


def _case(args: argparse.Namespace, repo: Any) -> tuple[dict, list[str], bool]:
    from opentine import _case, _continue_decision
    from opentine._json_shallow import loads
    from opentine._key_hygiene import ed25519_private

    verb = args.case_command
    if verb == "create":
        doc = loads(Path(args.file).read_bytes())
        oid, digest = _case.create(repo, ed25519_private(args.key), doc, now=_now(args))
        return {"record": oid, "digest": digest}, [f"case: {oid} ({digest})"], True
    if verb == "list":
        rows = [{"record": r["oid"], "signer": r["signer"], "signed": r["signed"],
                 "digest": r["claim"].get("digest"),
                 "title": (r["claim"].get("case") or {}).get("title")
                 if isinstance(r["claim"].get("case"), dict) else None}
                for r in _case.cases(repo)]  # fmt: skip
        return {"cases": rows}, [f"{r['record']} {r['title']}" for r in rows], True
    root, folder = _folders(args)
    if verb == "verify":
        body = _case.verify(repo, args.case, now=_now(args), root=root, folder=folder)
        lines = [f"case {args.case}: {body['status']}"] + [f"  {p}" for p in body["structure"]]
        lines += [f"  leaf {r['node']}: " + ("ok" if r["ok"] else r["why"]) for r in body["leaves"]]
        lines += [f"  defeater {d['id']} ({d['kind']}): {d['state']}: {d['detail']}"
                  for d in body["defeaters"]]  # fmt: skip
        if body["clock"]:
            lines.append(f"  update due {body['clock']['due_at']}"
                         + (" (overdue)" if body["clock"]["overdue"] else ""))  # fmt: skip
        return body, lines + [f"  ({body['note']})"], body["status"] == "verified"
    claim = (repo.get(args.case).payload().get("claim") or {}).get("case") or {}
    binds = claim.get("binds") or {}
    where = {"lineage": binds.get("lineage"), "generation": binds.get("generation"),
             "case": args.case, "now": _now(args), "root": root, "folder": folder}  # fmt: skip
    if verb == "continue":
        oid = _continue_decision.decide(repo, ed25519_private(args.key), **where,
                                        requester=args.requester)  # fmt: skip
        return {"record": oid, "case": args.case}, [f"continue decision: {oid}"], True
    found = _continue_decision.tally(repo, **where)
    body = {k: found[k] for k in ("lineage", "generation", "case", "case_status", "k", "counted",
                                  "decisions")}  # fmt: skip
    lines = [f"{found['counted']} of {found['k']} continue decisions (case {found['case_status']})"]
    lines += [f"  {d['record']} " + ("counted" if d["counted"] else f"not counted: {d['why']}")
              for d in found["decisions"]]  # fmt: skip
    return body, lines, found["ok"]


def _threshold(args: argparse.Namespace, repo: Any) -> tuple[dict, list[str], bool]:
    from opentine import _threshold as th
    from opentine._key_hygiene import ed25519_private

    verb = args.threshold_command
    if verb == "add":
        limit = {"eval": args.eval, "metric": args.metric, "op": args.op, "value": args.value}
        oid = th.add(repo, ed25519_private(args.key), threshold=args.threshold,
                     revision=args.revision, framework=args.framework, version=args.version,
                     tier=args.tier, limit=limit, now=_now(args))  # fmt: skip
        return {"record": oid, "threshold": args.threshold}, [f"entry: {oid}"], True
    if verb == "determine":
        oid = th.determine(repo, ed25519_private(args.key), threshold=args.threshold,
                           lineage=args.lineage, generation=args.generation,
                           variant=args.variant, observed=args.observed,
                           evidence=args.evidence, now=_now(args))  # fmt: skip
        crossed = repo.get(oid).payload()["claim"]["crossed"]
        return ({"record": oid, "threshold": args.threshold, "crossed": crossed},
                [f"determination: {oid} (crossed: {str(crossed).lower()})"], True)  # fmt: skip

    def keep(r: dict) -> bool:
        return args.threshold is None or (r["claim"] or {}).get("threshold") == args.threshold

    def row(r: dict, **more: Any) -> dict:
        return {"record": r["oid"], "signer": r["signer"], "counted": r["counted"],
                "why": r["why"], "claim": r["claim"], **more}  # fmt: skip

    entries = [row(r) for r in th.entries(repo) if keep(r)]
    dets = [row(r, crossed_now=r["crossed_now"]) for r in th.determinations(repo) if keep(r)]
    lines = [f"entry {r['record']}: " + ("counted" if r["counted"] else r["why"])
             for r in entries]  # fmt: skip
    lines += [f"determination {r['record']}: " + (f"crossed now: {r['crossed_now']}"
              if r["counted"] else r["why"]) for r in dets]  # fmt: skip
    return {"entries": entries, "determinations": dets}, lines, True


def _run(args: argparse.Namespace, name: str, schema: str, handler: Callable) -> None:
    from opentine._case import CaseError
    from opentine._continue_decision import ContinueError
    from opentine._threshold import ThresholdError
    from opentine.commands.common import _terminal, console
    from opentine.commands.errors import error
    from opentine.commands.json import emit
    from opentine.repo import Repo

    verb = getattr(args, f"{name}_command")
    try:
        body, lines, ok = handler(args, Repo.open(args.repo))
    except (CaseError, ContinueError, ThresholdError) as exc:
        raise error(exc, 1, prefix=f"{name} {verb}: ") from exc
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise error(exc, prefix=f"{name} {verb}: ") from exc
    if args.json:
        emit({"command": f"{name} {verb}", "schema": schema, **body, "ok": ok})
    else:
        for line in lines:
            console.print(_terminal(line), markup=False, highlight=False)
    if not ok:
        raise SystemExit(1)


def cmd_case(args: argparse.Namespace) -> None:
    _run(args, "case", CASE, _case)


def cmd_threshold(args: argparse.Namespace) -> None:
    _run(args, "threshold", THRESHOLD, _threshold)


COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {
    "case": cmd_case,
    "threshold": cmd_threshold,
}

__all__ = ["CASE", "COMMANDS", "THRESHOLD", "add_case_parsers", "cmd_case", "cmd_threshold"]
