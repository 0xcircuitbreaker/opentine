"""``tine dataset taint|derive|status|audit|probe-add|probe-reveal|probe-report`` (0.92).

``taint (--run RUN | --dataset FILE|DIGEST | --external URI) --reason TEXT``
signs a taint; ``derive FILE --op OP [--input FILE|DIGEST]... [--from-run RUN]...
[--source URI]`` records how a dataset was made; ``status FILE [--for-training]
[--policy P] [--lineage DIR]`` reports its taint, self-generated mark, audits and
provenance (``--for-training`` exits 1 when training on it is refused);
``audit FILE --key-file AUDITOR [--show-sample] [--reject POS]...`` signs a review of
its seeded sample. ``probe-add VISIBLE --rate R --output MIXED --candidate-out VIEW
--secret FILE``, ``probe-reveal --secret FILE`` and ``probe-report --eval DIR``
are contradiction probes (:mod:`opentine._probe_set`). See docs/DATA-LINEAGE.md.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from opentine import _safe_write

SCHEMA = "tine-cli-dataset-lineage/1"
VERBS = ("taint", "derive", "status", "audit", "probe-add", "probe-reveal", "probe-report")


def add_lineage_verbs(verbs: Any) -> None:
    taint = verbs.add_parser("taint", help="Taint a run, a dataset or an external source")
    group = taint.add_mutually_exclusive_group(required=True)
    group.add_argument("--run", metavar="RUN", help="Taint what this run produced")
    group.add_argument("--dataset", metavar="FILE|DIGEST", help="Taint this dataset file or digest")
    group.add_argument("--external", metavar="URI", help="Taint a source outside the repository")
    taint.add_argument("--reason", required=True, metavar="TEXT", help="Why it is tainted")
    derive = verbs.add_parser("derive", help="Record how a dataset was made (signed)")
    derive.add_argument("file", metavar="FILE", help="The dataset (JSON Lines)")
    derive.add_argument("--op", required=True, choices=("import", "generate", "subset",
                                                        "reencode", "mix"),
                        help="How the dataset was made")  # fmt: skip
    derive.add_argument("--input", action="append", default=[], metavar="FILE|DIGEST",
                        help="A dataset it was made from (repeatable)")  # fmt: skip
    derive.add_argument("--from-run", action="append", default=[], metavar="RUN",
                        help="A run that produced the data (generate)")  # fmt: skip
    derive.add_argument("--source", metavar="URI", help="The external source (import)")
    status = verbs.add_parser("status", help="Taint, self-generated mark, audits, provenance")
    status.add_argument("file", metavar="FILE", help="The dataset file to report on")
    status.add_argument("--for-training", action="store_true",
                        help="Exit 1 when training on it is refused")  # fmt: skip
    status.add_argument("--policy", metavar="FILE", help="A [promote] policy (its profile)")
    status.add_argument("--lineage", metavar="DIR", help="Also list marked variants")
    audit = verbs.add_parser("audit", help="Sign an independent review of a seeded sample")
    audit.add_argument("file", metavar="FILE", help="The dataset file being audited")
    audit.add_argument("--size", type=int, default=20, help="Sample size (at least 20)")
    audit.add_argument("--show-sample", action="store_true", help="List the sample; sign nothing")
    audit.add_argument("--reject", action="append", type=int, default=[], metavar="POS",
                       help="A sampled position the auditor rejects (repeatable)")  # fmt: skip
    add = verbs.add_parser("probe-add", help="Mix contradiction probes in at a sealed rate")
    add.add_argument("file", metavar="VISIBLE", help="The visible items to mix probes into (JSONL)")
    add.add_argument("--rate", required=True, help="Probe rate in (0, 1), sealed")
    add.add_argument("--out", required=True, metavar="MIXED", help="The scorer's copy")
    add.add_argument("--candidate-out", required=True, metavar="VIEW", help="id and input only")
    add.add_argument(
        "--secret",
        required=True,
        metavar="FILE",
        help="New owner-only (0600) seed file; never overwritten",
    )
    reveal = verbs.add_parser("probe-reveal", help="Open a probe commitment after the eval")
    reveal.add_argument(
        "--secret", required=True, metavar="FILE", help="The owner-only seed file probe-add wrote"
    )
    reveal.add_argument("--eval", action="append", default=[], metavar="DIR",
                        help="An eval run before the reveal, to judge against it")  # fmt: skip
    report = verbs.add_parser("probe-report", help="Probe answer rate of an eval")
    report.add_argument("--eval", required=True, metavar="DIR", help="The eval folder to measure")
    report.add_argument("--sign", action="store_true", help="Sign a probe report with --key-file")
    for verb in (taint, derive, audit, add, reveal, report):
        verb.add_argument("--key", required=verb is not report, metavar="KEY", help="Ed25519 key")
        verb.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
    for verb in (taint, derive, status, audit, add, reveal, report):
        verb.add_argument("--repo", default=".", metavar="PATH", help="Repository")
        verb.add_argument("--json", action="store_true", help="Print a JSON object")


def _digest(value: str) -> str:
    from opentine._data_fingerprint import describe_file

    return value if value.startswith("sha256:") else describe_file(Path(value))["digest"]


def _write_jsonl(path: str, rows: list[dict[str, Any]]) -> None:
    body = "".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n" for r in rows)
    _safe_write.make_dir(Path(path).parent)
    _safe_write.write_bytes(Path(path), body.encode("utf-8"))


def _status(args: argparse.Namespace, repo: Any) -> tuple[dict[str, Any], list[str]]:
    from opentine._data_fingerprint import describe_file
    from opentine._data_rules import rules, training
    from opentine._data_status import status

    found = status(repo, describe_file(Path(args.file)))
    body: dict[str, Any] = {"ok": True, "status": found, "training": None, "variants": None}
    if args.for_training:
        profile = None
        if args.policy:
            from opentine.promotion.checks import load_policy

            profile = load_policy(Path(args.policy)).get("profile")
        body["training"] = training(repo, found, rules(repo.path, profile))
        body["ok"] = not body["training"]["refusals"]
    if args.lineage:
        from opentine._data_variants import marked
        from opentine._lineage import read_folder

        body["variants"] = marked(repo, read_folder(Path(args.lineage)))
    mark = found["self_generated"]
    lines = [
        f"{found['digest']}: {'TAINTED' if found['tainted'] else 'clean'}, "
        f"{'self-generated' if mark['marked'] else 'not self-generated'}, "
        f"provenance {found['provenance']}",
        *(f"  taint: {t}" for t in found["taint"]),
    ]
    for row in (body["training"] or {}).get("refusals", []):
        lines.append(f"  refused {row['code']}: {row['detail']}")
    lines += [f"  variant {v['variant']}: {', '.join(v['why'])}" for v in body["variants"] or []]
    return body, lines


def _row(args: argparse.Namespace, repo: Any) -> tuple[dict[str, Any], list[str]]:
    from opentine import _data_lineage as dl
    from opentine import _probe_set as ps
    from opentine._data_fingerprint import describe_file, read_items
    from opentine._key_hygiene import ed25519_private
    from opentine._probe_report import evaluate
    from opentine.commands.common import resolve_run
    from opentine.promotion import _now

    verb = args.dataset_command
    if verb == "status":
        return _status(args, repo)
    if not args.key and verb != "probe-report":
        raise ValueError(f"{verb} needs a key file")
    key, at = (ed25519_private(args.key) if args.key else None), args.at or _now()
    if verb == "taint":
        source = ({"kind": "run", "id": resolve_run(repo, args.run)} if args.run else
                  {"kind": "dataset", "digest": _digest(args.dataset)} if args.dataset else
                  {"kind": "external", "uri": args.external})  # fmt: skip
        made = (describe_file(Path(args.dataset))
                if args.dataset and not args.dataset.startswith("sha256:") else None)  # fmt: skip
        oid = dl.taint(repo, source, args.reason, key, at, described=made)
        return {"ok": True, "record": oid, "source": source}, [f"tainted {source}: {oid}"]
    if verb == "derive":
        runs = [resolve_run(repo, r) for r in args.from_run]
        out = dl.derive(repo, args.op, describe_file(Path(args.file)), key, at,
                        inputs=[_digest(i) for i in args.input], source=args.source,
                        producing_runs=runs)  # fmt: skip
        c = out["claim"]
        return {"ok": True, "record": out["record"], "op": c["op"], "output": c["output"],
                "count": c["count"], "inputs": c["inputs"],
                "self_generated": c["self_generated"]}, [
            f"{c['op']} {c['output']} ({c['count']} items, self-generated "
            f"{str(c['self_generated']).lower()}): {out['record']}"]  # fmt: skip
    if verb == "audit":
        described = describe_file(Path(args.file))
        if args.show_sample:
            reveal = dl.audit_reveal(key, described["digest"])
            pos = dl.sample(described["digest"], reveal, described["count"], args.size)
            return {"ok": True, "record": None, "dataset": described["digest"],
                    "positions": pos, "verdict": None}, [f"sample: {pos}"]  # fmt: skip
        out = dl.audit(repo, described, key, at, size=args.size, rejected=args.reject)
        c = out["claim"]
        return {"ok": True, "record": out["record"], "dataset": c["dataset"],
                "positions": c["positions"], "verdict": c["verdict"]}, [
            f"audit {c['verdict']} of {c['dataset']}: {out['record']}"]  # fmt: skip
    if verb == "probe-add":
        from opentine._private_file import refuse_existing, write_new

        refuse_existing(args.secret)  # before the commitment lands in the op log
        out = ps.commit(repo, read_items(Path(args.file)), args.rate, key, at)
        _write_jsonl(args.out, out["set"]["scorer"])
        _write_jsonl(args.candidate_out, out["set"]["candidate"])
        write_new(args.secret, (json.dumps(out["secret"], sort_keys=True) + "\n").encode())
        return {"ok": True, "record": out["record"], "mixed": out["claim"]["mixed"],
                "items": out["claim"]["items"], "commitment": out["claim"]["commitment"]}, [
            f"committed {out['claim']['items']} items ({out['claim']['mixed']}): "
            f"{out['record']}"]  # fmt: skip
    if verb == "probe-reveal":
        from opentine import _json_shallow
        from opentine._private_file import read_owner_only

        out = ps.reveal(repo, _json_shallow.loads(read_owner_only(args.secret)), key, at,
                        evals=[Path(e) for e in args.eval])  # fmt: skip
        return {"ok": True, "record": out["record"], "commit": out["claim"]["commit"],
                "probes": out["claim"]["probes"]}, [f"revealed: {out['record']}"]  # fmt: skip
    found = evaluate(repo, Path(args.eval))
    record = None
    if args.sign:
        if key is None:
            raise ValueError("--sign needs --key-file")
        from opentine._probe_report import sign_report

        record = sign_report(repo, found, key, at)
    return {"ok": not found["findings"], "report": found, "record": record}, [
        f"probes {found['rate'] or 'n/a'} passed, interval {found['interval']}",
        *(f"  {f['code']}: {f['detail']}" for f in found["findings"])]  # fmt: skip


def cmd_lineage(args: argparse.Namespace) -> None:
    from opentine._data_fingerprint import FingerprintError
    from opentine._dataset_taint import TaintFilterError
    from opentine._lineage import LineageTooLarge
    from opentine.commands.common import _terminal, console
    from opentine.commands.errors import error
    from opentine.commands.json import emit
    from opentine.repo import Repo
    from opentine.repository._holds import HoldError

    verb = args.dataset_command
    try:
        body, lines = _row(args, Repo.open(args.repo))
    except (OSError, ValueError, KeyError, PermissionError, HoldError, TaintFilterError,
            FingerprintError, LineageTooLarge) as exc:  # fmt: skip
        raise error(exc, prefix=f"dataset {verb}: ") from exc
    if args.json:
        emit({"command": f"dataset {verb}", "schema": SCHEMA, **body})
    else:
        for line in lines:
            console.print(_terminal(line), markup=False)
    if body.get("ok") is False:
        raise SystemExit(1)


__all__ = ["SCHEMA", "VERBS", "add_lineage_verbs", "cmd_lineage"]
