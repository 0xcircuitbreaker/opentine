"""``tine feed publish|show|cosign|push|subscribe|status|hub|report|export`` (0.99).

The verified-results feed (docs/FEED.md): a publisher appends existing signed
attestations to its feed log (:mod:`opentine._feed`), witnesses cosign its
checkpoint (``tine trust witness feed``, :mod:`opentine._feed_witness`), and any
node subscribes (:mod:`opentine._feed_subscribe`) from a snapshot file or a
``tine serve`` tenant (``tine feed push`` uploads one). ``hub``, ``report``
and ``export`` work on what this node accepted (:mod:`opentine._feed_hub`).
Refusals are ``feed.*``, ``verdict.*``, ``witness.*`` and ``hub.*`` codes,
all command-level; an integrity refusal exits 4.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from opentine.commands.common import console
from opentine.commands.errors import VERIFICATION_FAILED, fail
from opentine.commands.text import plain_text

# CLI layout batch 2 (0.99.10): ``tine hub verdicts|delist-verdict|export`` is rewritten
# onto this parser's ``hub|report|export``. Those ``tine feed`` spellings were removed in
# 0.99.16, so every --json here is ``tine-cli-hub-verdicts/1``.
CANONICAL = {"hub": "hub verdicts", "report": "hub delist-verdict", "export": "hub export"}
HUB_SCHEMA = "tine-cli-hub-verdicts/1"
VERBS = ("publish", "show", "cosign", "push", "subscribe", "status", "hub", "report", "export")


def add_feed_parser(sub: Any) -> None:
    feed = sub.add_parser("feed", help="Publish, witness and subscribe to verified-results feeds")
    actions = feed.add_subparsers(dest="feed_command", required=True)
    verbs = {}
    verbs["publish"] = actions.add_parser("publish", help="Append signed attestations")
    verbs["publish"].add_argument("oids", nargs="+", metavar="ATTESTATION",
                                  help="Signed attestation oids to append")  # fmt: skip
    listing = verbs["publish"].add_mutually_exclusive_group()
    listing.add_argument(
        "--list",
        dest="listed",
        action="store_true",
        default=None,
        help="Opt in to hub listing (feeds are private by default)",
    )
    listing.add_argument("--private", dest="listed", action="store_false",
                         help="Withdraw a hub listing")  # fmt: skip
    verbs["show"] = actions.add_parser("show", help="Write the feed snapshot subscribers read")
    verbs["show"].add_argument("--out", metavar="FILE", help="Write the snapshot here")
    verbs["cosign"] = actions.add_parser("cosign", help="Merge witness cosignatures")
    verbs["cosign"].add_argument("notes", nargs="+", metavar="CHECKPOINT",
                                 help="Witnessed copies of the current checkpoint")  # fmt: skip
    verbs["push"] = actions.add_parser("push", help="Upload the snapshot to a tine serve tenant")
    verbs["push"].add_argument("url", metavar="URL", help="Tenant URL (.../v1/tenants/T)")
    verbs["subscribe"] = actions.add_parser("subscribe", help="Check feeds and record verdicts")
    verbs["subscribe"].add_argument("sources", nargs="+", metavar="SOURCE",
                                    help="Snapshot file or tine serve tenant URL")  # fmt: skip
    verbs["subscribe"].add_argument("--log-vkey", action="append", metavar="VKEY",
                                    help="Pin a feed's log key (else first use)")  # fmt: skip
    verbs["subscribe"].add_argument(
        "--witness-vkey",
        action="append",
        metavar="VKEY",
        help="A witness to count (if pinned)",
    )
    verbs["subscribe"].add_argument(
        "--witnesses",
        type=int,
        metavar="N",
        help="Trusted witnesses a verdict needs (default 1; 0: none)",
    )
    for name in ("push", "subscribe"):
        verbs[name].add_argument("--token-env", metavar="ENV", help="Bearer token variable")
    verbs["subscribe"].add_argument(
        "--source-token",
        action="append",
        metavar="URL=ENV",
        help="Bearer token variable for one server (repeatable)",
    )
    verbs["status"] = actions.add_parser("status", help="What this node accepted per feed")
    verbs["hub"] = actions.add_parser("hub", help="The index of listed, federated verdicts")
    verbs["hub"].add_argument("--query", metavar="TEXT", help="Only verdicts mentioning TEXT")
    verbs["hub"].add_argument("--write", metavar="FILE", help="Write the canonical index here")
    verbs["report"] = actions.add_parser("report", help="Report and delist a verdict")
    verbs["report"].add_argument("verdict", metavar="VERDICT",
                                 help="The federated verdict's digest")  # fmt: skip
    verbs["report"].add_argument("--reason", required=True, help="Why it is delisted")
    verbs["export"] = actions.add_parser("export", help="Federated verdicts as HF/EEE rows")
    verbs["export"].add_argument("--format", required=True, choices=("hf-eval-results", "eee"),
        help="hf-eval-results (model hub results) or eee (Every Eval Ever)")  # fmt: skip
    verbs["export"].add_argument("--bundle-url", metavar="URL", help="Link rows to this bundle")
    verbs["export"].add_argument("--out", metavar="FILE", help="Write the rows here")
    for parser in verbs.values():
        parser.add_argument("--repo", default=".", metavar="PATH", help="Repository")
        parser.add_argument("--json", action="store_true", help="Emit a JSON object instead")


def _vkeys(values: list[str]) -> dict[str, str]:
    from opentine.repository._tlog_note import parse_vkey

    return {parse_vkey(v)[0]: v.strip() for v in values}


def _read(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(1 << 20)


def _write(path: str, data: bytes) -> None:
    from opentine._codec_io import atomic_write_bytes

    atomic_write_bytes(Path(path), data)


def body(args: argparse.Namespace, repo: Any) -> dict[str, Any]:
    from opentine import _feed, _feed_hub, _feed_subscribe
    from opentine.kernel import canonical_json

    verb, store = args.feed_command, Path(repo.path)
    if verb == "publish":
        row = _feed.publish(repo, args.oids, listed=args.listed)
        return {"command": "feed publish", "schema": "tine-cli-feed-ops/1", "ok": True,
                "listed": _feed.is_listed(repo), **row}  # fmt: skip
    if verb == "show":
        snap = _feed.snapshot(repo)
        if args.out:
            _write(args.out, canonical_json(snap) + b"\n")
        return snap
    if verb == "cosign":
        row = _feed.cosign(repo, [_read(p) for p in args.notes])
        return {"command": "feed cosign", "schema": "tine-cli-feed-ops/1", "ok": True, **row}
    if verb == "push":
        from opentine._feed_push import push

        return push(args.url, canonical_json(_feed.snapshot(repo)), args.token_env)
    if verb == "subscribe":
        pins = _vkeys(args.log_vkey or [])
        need = 1 if args.witnesses is None else max(0, args.witnesses)
        return _feed_subscribe.subscribe(store, args.sources, log_vkeys=pins,
                                         witness_vkeys=args.witness_vkey or [],
                                         quorum=need,
                                         token_env=args.token_env,
                                         source_tokens=args.source_token)  # fmt: skip
    if verb == "status":
        return _feed_subscribe.status(store)
    if verb == "hub":
        if args.write:
            _write(args.write, _feed_hub.index_bytes(store))
        return _feed_hub.index(store, args.query)
    if verb == "report":
        return _feed_hub.report(store, args.verdict, args.reason)
    row = _feed_hub.export(store, args.format, args.bundle_url)
    if args.out:
        _write(args.out, canonical_json(row["results"]) + b"\n")
    return row


def _typed_hub(args: argparse.Namespace) -> bool:
    # `tine feed hub|report|export` were removed in 0.99.16: these words are only
    # reached through `tine hub verdicts|delist-verdict|export` now, so they always
    # print tine-cli-hub-verdicts/1 (tine-cli-feed-hub/1 stays published, unemitted).
    return args.feed_command in CANONICAL


def _as_hub(args: argparse.Namespace, row: dict[str, Any], store: Path) -> dict[str, Any]:
    from opentine import _feed_hub

    row = {**row, "command": CANONICAL[args.feed_command], "schema": HUB_SCHEMA}
    return {**row, "refused": _feed_hub.refused(store)} if args.feed_command == "hub" else row


def text(row: dict[str, Any]) -> list[str]:
    command = (
        row["command"].replace("hub verdicts", "feed hub").replace("hub export", "feed export")
    )
    if command == "feed subscribe":
        lines = []
        for source in row["sources"]:
            head = source.get("origin") or source["source"]
            if source["code"]:
                lines.append(f"{'OFFLINE' if source['ok'] else 'REFUSED'} {head} "
                             f"{source['code']}: {source['detail']}")  # fmt: skip
                continue
            lines.append(f"FEED {head} size {source['size']} witnesses "
                         f"{','.join(source['witnesses']) or '-'}")  # fmt: skip
            lines += [f"  {v['status']} {v['verdict']}{' ' + v['code'] if v['code'] else ''}"
                      for v in source["verdicts"]]  # fmt: skip
        return lines
    if command == "feed status":
        return [f"{f['origin']} size {f['size']} {f['verdicts']}" for f in row["feeds"]]
    if command == "feed hub":
        return [f"{f['origin']} {v['verdict']}" for f in row["feeds"] for v in f["verdicts"]]
    if command == "feed export":
        return [f"{len(row['results'])} {row['format']} rows (field names assumed)"]
    keys = ("origin", "size", "signatures", "delisted", "stored")
    return [command + " " + " ".join(f"{k}={row[k]}" for k in keys if k in row)]


def cmd_feed(args: argparse.Namespace) -> None:
    from opentine._feed import FeedError
    from opentine.commands.json import emit
    from opentine.repo import Repo

    prefix = "tine hub: " if _typed_hub(args) else "tine feed: "
    try:
        repo = Repo.open(args.repo)
        row = body(args, repo)
        if _typed_hub(args):
            row = _as_hub(args, row, Path(repo.path))
    except FeedError as exc:
        code = VERIFICATION_FAILED if exc.code.startswith(("feed.", "verdict.")) else 1
        fail(f"{exc.code}: {exc}", code, prefix=prefix, cause=exc)
    except (OSError, ValueError, KeyError) as exc:
        fail(exc, prefix=prefix, cause=exc)
    if args.json or (args.feed_command == "show" and not args.out):
        emit(row)
    else:
        for line in text(row):
            console.print(plain_text(line), markup=False, highlight=False)
    if not row.get("ok", True):
        sys.exit(VERIFICATION_FAILED)


COMMANDS = {"feed": cmd_feed}

__all__ = ["CANONICAL", "COMMANDS", "HUB_SCHEMA", "VERBS", "add_feed_parser", "cmd_feed"]
