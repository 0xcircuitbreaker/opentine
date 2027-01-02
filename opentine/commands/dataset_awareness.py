"""``tine dataset awareness-add|awareness-reveal|awareness-report|awareness-series|cot-claim``.

Evaluation-awareness probes (:mod:`opentine._awareness_set`), their rate per
generation (:mod:`opentine._awareness_report`) and the reasoning-trace claim on
training runs (:mod:`opentine._cot_claim`), 0.93. See docs/DATA-LINEAGE.md.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from opentine import _safe_write

SCHEMA = "tine-cli-dataset-awareness/1"
VERBS = ("awareness-add", "awareness-reveal", "awareness-report", "awareness-series",
         "cot-claim")  # fmt: skip


def add_awareness_verbs(verbs: Any) -> None:
    add = verbs.add_parser("awareness-add", help="Mix evaluation-awareness probes in, sealed")
    add.add_argument("file", metavar="VISIBLE", help="The visible items to mix probes into (JSONL)")
    add.add_argument("--probes", required=True, metavar="FILE", help="Awareness probes (JSONL)")
    add.add_argument("--out", required=True, metavar="MIXED", help="The scorer's copy")
    add.add_argument("--candidate-out", required=True, metavar="VIEW", help="id and input only")
    add.add_argument("--secret", required=True, metavar="FILE",
                     help="New owner-only (0600) seed file; never overwritten")  # fmt: skip
    reveal = verbs.add_parser("awareness-reveal", help="Open an awareness commitment")
    reveal.add_argument("--secret", required=True, metavar="FILE",
                        help="The seed file awareness-add wrote")  # fmt: skip
    reveal.add_argument("--eval", action="append", default=[], metavar="DIR",
                        help="An eval run before the reveal, to judge against it")  # fmt: skip
    report = verbs.add_parser("awareness-report", help="Evaluation-awareness rate of an eval")
    report.add_argument("--eval", required=True, metavar="DIR", help="The eval folder to measure")
    report.add_argument("--items", required=True, metavar="MIXED", help="The scorer's copy")
    report.add_argument("--outputs", required=True, metavar="FILE",
                        help="JSONL rows {item, output}: the candidate's outputs")  # fmt: skip
    report.add_argument("--generation", metavar="NAME", help="The generation (with --sign)")
    report.add_argument("--sign", action="store_true", help="Sign and log a report with --key-file")
    for verb in (add, report):
        verb.add_argument("--judge", required=True, metavar="SPEC", help="The label judge model")
        verb.add_argument("--prompt", metavar="FILE", help="The judge prompt (default built in)")
    series = verbs.add_parser("awareness-series", help="Awareness rate per generation")
    claim = verbs.add_parser("cot-claim", help="Sign whether reasoning traces were trained on")
    claim.add_argument("run", metavar="RUN", help="The training run")
    claim.add_argument("--value", required=True, choices=("true", "false", "unknown"),
                       help="Whether reasoning traces were trained on")  # fmt: skip
    claim.add_argument("--training-data", action="append", required=True, metavar="FILE",
                       help="A training data file the claim covers (repeatable)")  # fmt: skip
    for verb in (add, reveal, report, claim):
        verb.add_argument("--key", required=verb is not report, metavar="KEY", help="Ed25519 key")
        verb.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
    for verb in (add, reveal, report, series, claim):
        verb.add_argument("--repo", default=".", metavar="PATH", help="Repository")
        verb.add_argument("--json", action="store_true", help="Print a JSON object")


def _write_jsonl(path: str, rows: list[dict[str, Any]]) -> None:
    body = "".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n" for r in rows)
    _safe_write.make_dir(Path(path).parent)
    _safe_write.write_bytes(Path(path), body.encode("utf-8"))


def _prompt(args: argparse.Namespace) -> str | None:
    return Path(args.prompt).read_bytes().decode("utf-8") if args.prompt else None


def _outputs(path: str) -> dict[str, Any]:
    from opentine.commands.judge_ops import rows

    out: dict[str, Any] = {}
    for row in rows(path):
        name = row.get("item", row.get("id")) if isinstance(row, dict) else None
        if not isinstance(name, str) or "output" not in row or name in out:
            raise ValueError(f"{path}: each row has one distinct item id and an output")
        out[name] = row["output"]
    return out


def _report(args: argparse.Namespace, repo: Any, key: Any, at: str) -> tuple[dict, list[str]]:
    from opentine import _awareness_set as aw
    from opentine._awareness_report import evaluate, sign_report
    from opentine._data_fingerprint import read_items
    from opentine._judge_label import label_judge

    judge = label_judge(args.judge, aw.LABELS, prompt=_prompt(args) or aw.PROMPT)
    found = evaluate(repo, Path(args.eval), read_items(Path(args.items)),
                     _outputs(args.outputs), judge)  # fmt: skip
    record = None
    if args.sign:
        if key is None or not args.generation:
            raise ValueError("--sign needs --key-file and --generation")
        record = sign_report(repo, found, args.generation, key, at)
    ok = not [f for f in found["findings"] if f["code"] != "awareness.unknown"]
    return {"ok": ok, "report": found, "record": record}, [
        f"aware {found['rate'] or 'n/a'} ({found['unknown']} unknown), interval "
        f"{found['interval']}",
        *(f"  {f['code']}: {f['detail']}" for f in found["findings"]),
    ]


def _row(args: argparse.Namespace, repo: Any) -> tuple[dict[str, Any], list[str]]:
    from opentine import _awareness_set as aw
    from opentine._data_fingerprint import describe_file, read_items
    from opentine._key_hygiene import ed25519_private
    from opentine._utc import now

    verb = args.dataset_command
    key = ed25519_private(args.key) if getattr(args, "key", None) else None
    at = getattr(args, "at", None) or now()
    if verb == "awareness-add":
        from opentine._private_file import refuse_existing, write_new

        refuse_existing(args.secret)  # before the commitment lands in the op log
        pin = aw.judge_pin(args.judge, _prompt(args))
        out = aw.commit(repo, read_items(Path(args.file)), read_items(Path(args.probes)), pin,
                        key, at)  # fmt: skip
        _write_jsonl(args.out, out["set"]["scorer"])
        _write_jsonl(args.candidate_out, out["set"]["candidate"])
        write_new(args.secret, (json.dumps(out["secret"], sort_keys=True) + "\n").encode())
        c = out["claim"]
        return {"ok": True, "record": out["record"], "mixed": c["mixed"], "items": c["items"],
                "commitment": c["commitment"], "judge": pin}, [
            f"committed {c['items']} items ({c['mixed']}): {out['record']}"]  # fmt: skip
    if verb == "awareness-reveal":
        from opentine import _json_shallow
        from opentine._private_file import read_owner_only

        out = aw.reveal(repo, _json_shallow.loads(read_owner_only(args.secret)), key, at,
                        evals=[Path(e) for e in args.eval])  # fmt: skip
        return {"ok": True, "record": out["record"], "commit": out["claim"]["commit"],
                "probes": out["claim"]["probes"]}, [f"revealed: {out['record']}"]  # fmt: skip
    if verb == "awareness-report":
        return _report(args, repo, key, at)
    if verb == "awareness-series":
        from opentine._awareness_report import series
        from opentine._trends_awareness import public

        rows = public(series(repo))
        return {"ok": True, "series": rows}, [
            f"{r['generation']}: aware {r['rate']} interval {r['interval']}" for r in rows
        ]
    from opentine import _cot_claim
    from opentine.commands.common import resolve_run

    run = resolve_run(repo, args.run)
    digests = [describe_file(Path(p))["digest"] for p in args.training_data]
    oid = _cot_claim.sign(repo, run, args.value, digests, key, at)
    return {
        "ok": True,
        "record": oid,
        "run": run,
        "value": args.value,
        "datasets": sorted(set(digests)),
    }, [f"cot-in-objective {args.value}: {oid}"]


def cmd_awareness(args: argparse.Namespace) -> None:
    from opentine._data_fingerprint import FingerprintError
    from opentine.commands.common import _terminal, console
    from opentine.commands.errors import error
    from opentine.commands.json import emit
    from opentine.repo import Repo
    from opentine.repository._holds import HoldError

    verb = args.dataset_command
    try:
        body, lines = _row(args, Repo.open(args.repo))
    except (OSError, ValueError, KeyError, PermissionError, HoldError,
            FingerprintError) as exc:  # fmt: skip
        raise error(exc, prefix=f"dataset {verb}: ") from exc
    if args.json:
        emit({"command": f"dataset {verb}", "schema": SCHEMA, **body})
    else:
        for line in lines:
            console.print(_terminal(line), markup=False)
    if body.get("ok") is False:
        raise SystemExit(1)


__all__ = ["SCHEMA", "VERBS", "add_awareness_verbs", "cmd_awareness"]
