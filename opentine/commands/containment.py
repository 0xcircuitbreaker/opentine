"""``tine safety containment record|check|scan`` (0.69): sandbox policy and containment evidence.

``record RUN --policy FILE --key-file KEY`` signs and holds the run's sandbox policy
(:mod:`opentine._containment`); ``check RUN [--policy FILE|--digest D]`` compares
the recorded digest with the declared one and exits 1 on
``sandbox-policy-mismatch``; ``scan RUN [--key-file KEY]`` runs the advisory
detectors over the run's recorded steps and, with a key, signs and holds each
new finding (:mod:`opentine._containment_detect`). ``import-violations RUN
FILE --format srt|agents-sdk --key-file KEY`` (0.97) signs an exported sandbox log's
violations onto the run and ``violations RUN`` lists them, exiting 1 on an
edited, unsigned or dropped record (:mod:`opentine._sandbox_violation_records`).
OpenTine runs no sandbox itself. Budgets are ``tine budget``
(:mod:`opentine.commands.budget`).
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from pathlib import Path
from typing import Any

from opentine import _json_shallow
from opentine.commands.case import COMMANDS as CASE_COMMANDS
from opentine.commands.case import add_case_parsers
from opentine.commands.common import _terminal, console, resolve_run
from opentine.commands.errors import error
from opentine.commands.ingest import COMMANDS as INGEST_COMMANDS
from opentine.commands.ingest import add_ingest_parser
from opentine.commands.interp import COMMANDS as INTERP_COMMANDS
from opentine.commands.interp import add_interp_parser
from opentine.commands.judge import COMMANDS as JUDGE_COMMANDS
from opentine.commands.judge import add_judge_parser
from opentine.commands.keyless import COMMANDS as KEYLESS_COMMANDS
from opentine.commands.keyless import add_keyless_parser
from opentine.commands.oms import COMMANDS as OMS_COMMANDS
from opentine.commands.oms import add_oms_parser
from opentine.commands.organism import COMMANDS as ORGANISM_COMMANDS
from opentine.commands.organism import add_organism_parser
from opentine.commands.policy import COMMANDS as POLICY_COMMANDS
from opentine.commands.policy import add_policy_parser
from opentine.commands.provenance import COMMANDS as PROVENANCE_COMMANDS
from opentine.commands.provenance import add_provenance_parser
from opentine.commands.transcripts import COMMANDS as TRANSCRIPTS_COMMANDS
from opentine.commands.transcripts import add_transcripts_parser
from opentine.commands.tripwire import COMMANDS as TRIPWIRE_COMMANDS
from opentine.commands.tripwire import add_tripwire_parser

SCHEMA = "tine-cli-containment/1"


def add_containment_parser(subparsers: argparse._SubParsersAction) -> None:
    add_keyless_parser(subparsers)  # 0.74: tine trust keyless verify
    add_oms_parser(subparsers)  # 0.95: tine export oms sign|verify (also `tine oms`)
    add_ingest_parser(subparsers)  # 0.77: tine ingest --batch, policy|verify|serve|packs
    add_organism_parser(subparsers)  # 0.72: tine safety organism tag|untag|approve|status|gate
    add_interp_parser(
        subparsers
    )  # 0.83: tine safety interp store|list|export|calibrate|check|score
    add_provenance_parser(subparsers)  # 0.84: tine trust provenance embed|verify
    add_transcripts_parser(
        subparsers
    )  # 0.74: tine transcripts index|search|similar|cluster|label|flags
    add_policy_parser(subparsers)  # 0.75 (release 0.74.0): tine policy check|list|show
    add_judge_parser(
        subparsers
    )  # 0.89: tine eval judge classify|label|queue|agreement|validate|...
    add_tripwire_parser(subparsers)  # 0.91: tine safety tripwire add|remove|list|check|trips
    add_case_parsers(subparsers)  # 0.96: tine safety case, tine safety threshold
    parser = subparsers.add_parser("containment", help="Sandbox policy and containment evidence")
    verbs = parser.add_subparsers(dest="containment_command", required=True)
    rec = verbs.add_parser("record", help="Sign and hold a run's sandbox policy")
    rec.add_argument("--policy", required=True, metavar="FILE", help="Sandbox policy JSON")
    check = verbs.add_parser("check", help="Compare the recorded policy digest to the declared")
    which = check.add_mutually_exclusive_group()
    which.add_argument("--policy", metavar="FILE", help="The declared sandbox policy JSON")
    which.add_argument("--digest", metavar="DIGEST", help="The pinned sha256: policy digest")
    scan = verbs.add_parser("scan", help="Advisory detectors over a run's recorded steps")
    scan.add_argument("--key", metavar="KEY", help="Sign and hold each new finding")
    imp = verbs.add_parser("import-violations", help="Sign a sandbox's exported violations")
    imp.add_argument("--format", required=True, choices=("srt", "agents-sdk"), dest="fmt",
                     help="Which sandbox wrote the log")  # fmt: skip
    imp.add_argument("--key", required=True, metavar="KEY", help="Pinned runner/auditor key")
    imp.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default now)")
    seen = verbs.add_parser("violations", help="List a run's imported sandbox violations")
    for verb in (rec, check, scan, imp, seen):
        verb.add_argument("run", metavar="RUN", help="The run (id or ref)")
    imp.add_argument("file", metavar="FILE", help="The exported sandbox log")
    for verb in (check, scan):
        verb.add_argument("--strict", action="store_true", help="Advisory findings block too")
    rec.add_argument("--key", required=True, metavar="KEY", help="Ed25519 private key")
    for verb in (rec, check, scan, imp, seen):
        verb.add_argument("--repo", default=".", metavar="PATH", help="Repository")
        verb.add_argument("--json", action="store_true", help="Print a JSON object")


def _json(path: str) -> Any:
    return _json_shallow.loads_file(Path(path).read_bytes())


def _key(path: str) -> Any:
    from opentine._key_hygiene import ed25519_private

    return ed25519_private(path)


def _record(args: argparse.Namespace, repo: Any) -> tuple[dict[str, Any], list[str]]:
    from opentine import _containment

    run = resolve_run(repo, args.run)
    policy = _json(args.policy)
    oid = _containment.record(repo, run, policy, _key(args.key))
    digest = _containment.digest(policy)
    return {"run": run, "record": oid, "policy_digest": digest}, [f"{run}: {digest} ({oid})"]


def _check(args: argparse.Namespace, repo: Any) -> tuple[dict[str, Any], list[str]]:
    from opentine import _containment

    declared = _containment.digest(_json(args.policy)) if args.policy else args.digest
    body = _containment.check(repo, resolve_run(repo, args.run), declared)
    if args.strict and body["findings"]:
        body["ok"] = False
    lines = [f"{p['policy_digest']} {p['verification']}" for p in body["policies"]]
    lines += [f"{f['code']}: {f['message']}" for f in body["findings"]]
    return {**body, "strict": args.strict}, lines or ["no sandbox policy recorded"]


def _scan(args: argparse.Namespace, repo: Any) -> tuple[dict[str, Any], list[str]]:
    from opentine import _containment, _containment_detect
    from opentine._containment_records import rfc3339

    run = resolve_run(repo, args.run)
    found = _containment_detect.scan_run(repo.load_run(run), _containment.allowlist(repo, run))
    recorded: list[str] = []
    if args.key:
        import time

        key, at = _key(args.key), rfc3339(time.time())
        have = {r["digest"] for r in _containment_detect.recorded(repo, run)}
        for f in found:
            mark = _containment_detect.mark(_containment_detect.claim_for(f, run, at))
            if mark not in have:
                recorded.append(_containment_detect.record(repo, run, f, key, at))
                have.add(mark)
    body = {"run": run, "ok": not (args.strict and found), "strict": args.strict,
            "findings": found, "recorded": recorded}  # fmt: skip
    lines = [f"{f['code']} step {f['step']}: {f['detail']}" for f in found]
    return body, lines or ["no containment findings"]


def _import(args: argparse.Namespace, repo: Any) -> tuple[dict[str, Any], list[str]]:
    from opentine._sandbox_violation_records import import_file

    run = resolve_run(repo, args.run)
    body = import_file(repo, run, args.fmt, Path(args.file).read_bytes(), _key(args.key),
                       at=args.at)  # fmt: skip
    return body, [f"{run}: {len(body['recorded'])} recorded, {len(body['duplicates'])} "
                  f"already on the run, of {body['violations']} violations"]  # fmt: skip


def _violations(args: argparse.Namespace, repo: Any) -> tuple[dict[str, Any], list[str]]:
    from opentine._sandbox_violation_records import lines, listing

    run = resolve_run(repo, args.run)
    return listing(repo, run), lines(repo, run) or ["no sandbox violations imported"]


def cmd_containment(args: argparse.Namespace) -> None:
    from opentine.commands.json import emit
    from opentine.repo import Repo

    verb = args.containment_command
    handler = {"record": _record, "check": _check, "scan": _scan,
               "import-violations": _import, "violations": _violations}[verb]  # fmt: skip
    try:
        repo = Repo.open(args.repo)
        body, lines = handler(args, repo)
    except (OSError, ValueError, KeyError) as exc:
        raise error(exc, prefix=f"containment {verb}: ") from exc
    if args.json:
        emit({"command": f"containment {verb}", "schema": SCHEMA, **body})
    else:
        for line in lines:
            console.print(_terminal(line), markup=False)
    if verb in ("check", "scan", "violations") and not body["ok"]:
        raise SystemExit(1)


COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {
    "containment": cmd_containment,
    **ORGANISM_COMMANDS,
    **INTERP_COMMANDS,
    **PROVENANCE_COMMANDS,
    **TRANSCRIPTS_COMMANDS,
    **POLICY_COMMANDS,
    **KEYLESS_COMMANDS,
    **OMS_COMMANDS,
    **INGEST_COMMANDS,
    **JUDGE_COMMANDS,
    **TRIPWIRE_COMMANDS,
    **CASE_COMMANDS,
}
