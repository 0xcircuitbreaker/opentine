"""``tine ingest rule add|run|verify|list`` (0.94): score an ingest stream with a rule.

``add NAME --stream S --scorer python:FILE.py:FUNC --key-file KEY`` signs and holds
a rule bound to the stream's current signed sampling policy
(:mod:`opentine._ingest_rule`); ``--closure sha256:...`` pins the scorer's
closure, ``--floor`` and ``--max-drop`` set when a batch's mean score is a
regression (an alert trigger, :mod:`opentine._alerts_loop`), ``--from-start``
also scores batches already ingested. ``run RULE --key-file KEY`` scores every
pending batch with the isolated scorer; ``verify RULE`` recomputes the sampled
units and exits 1 on a ``fail`` finding (``--strict``: on any finding);
``list [--stream S]`` lists held rules. ``--json`` follows
``tine-cli-ingest-rule-1``.
"""

from __future__ import annotations

import argparse
from typing import Any

SCHEMA = "tine-cli-ingest-rule/1"


def add_rule_parser(verbs: Any) -> list[Any]:
    rule = verbs.add_parser("rule", help="Score an ingest stream with a signed scoring rule")
    acts = rule.add_subparsers(dest="rule_command", required=True)
    add = acts.add_parser("add", help="Sign and hold a scoring rule for a stream")
    add.add_argument("name", metavar="NAME", help="The rule's name")
    add.add_argument("--stream", required=True, metavar="NAME", help="The ingest stream")
    add.add_argument("--scorer", required=True, metavar="SPEC", help="python:FILE.py:FUNC")
    add.add_argument("--closure", metavar="DIGEST", help="Pin the scorer closure (sha256:...)")
    add.add_argument("--floor", type=float, metavar="X", help="A mean below X is a regression")
    add.add_argument("--max-drop", type=float, metavar="X",
                     help="A mean more than X below the last one is a regression")  # fmt: skip
    add.add_argument("--from-start", action="store_true", help="Also score earlier batches")
    run = acts.add_parser("run", help="Score every pending batch with the isolated scorer")
    run.add_argument("rule", metavar="RULE", help="The rule id")
    for verb in (add, run):
        verb.add_argument("--key", required=True, metavar="KEY", help="Ed25519 private key")
    check = acts.add_parser("verify", help="Recompute the sampled units and check verdicts")
    check.add_argument("rule", metavar="RULE", help="The rule id")
    check.add_argument("--strict", action="store_true", help="Advisory findings block too")
    listing = acts.add_parser("list", help="The held scoring rules")
    listing.add_argument("--stream", metavar="NAME", help="Only this stream's rules")
    return [add, run, check, listing]


def handle(args: argparse.Namespace, repo: Any, now_ms: int) -> tuple[dict, list[str], int]:
    from opentine import _ingest_rule, _ingest_rule_run
    from opentine._key_hygiene import ed25519_private
    from opentine._utc import rfc3339_utc

    verb, at = args.rule_command, rfc3339_utc(now_ms / 1000)
    if verb == "add":
        doc = _ingest_rule.build(repo, args.name, args.stream, args.scorer, issued_at=at,
                                 closure=args.closure, floor=args.floor,
                                 max_drop=args.max_drop,
                                 from_start=args.from_start)  # fmt: skip
        oid = _ingest_rule.record(repo, doc, ed25519_private(args.key))
        body = {"rule": {"id": oid, "digest": _ingest_rule.digest(doc), **doc}}
        return body, [f"rule {doc['name']} on {doc['stream']} from batch {doc['from_seq']}: "
                      f"{oid}"], 0  # fmt: skip
    if verb == "run":
        rows = _ingest_rule_run.run(repo, args.rule, ed25519_private(args.key), at=at)
        lines = [f"batch {r['batch_seq']}: {r['units']} unit(s), mean {r['mean']} ({r['id']})"
                 for r in rows] or ["no pending batch"]  # fmt: skip
        return {"rule": args.rule, "verdicts": rows}, lines, 0
    if verb == "list":
        rows = []
        for oid in _ingest_rule.rules(repo, args.stream):
            claim = _ingest_rule.read(repo, oid)["claim"]
            rows.append({"id": oid, "name": claim["name"], "stream": claim["stream"],
                         "scorer": claim["scorer"], "from_seq": claim["from_seq"]})  # fmt: skip
        return {"rules": rows}, [f"{r['stream']}\t{r['name']}\t{r['id']}" for r in rows] or [
            "no scoring rules"], 0  # fmt: skip
    report = _ingest_rule_run.verify(repo, args.rule)
    blocking = [f for f in report["findings"] if args.strict or f["level"] == "fail"]
    lines = [f"{f['level']}: {f['code']} {f['message']}" for f in report["findings"]]
    state = "ok" if not blocking else "FAILED"
    lines.append(f"{report['name']} on {report['stream']}: {report['scored']} of "
                 f"{report['batches']} batch(es) scored: {state}")  # fmt: skip
    return {"report": report}, lines, 1 if blocking else 0


__all__ = ["SCHEMA", "add_rule_parser", "handle"]
