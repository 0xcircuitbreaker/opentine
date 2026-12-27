"""``tine hub list|report|delist|records|index|search`` (0.99; docs/HUB.md).

Private by default: nothing is in a hub index unless a pinned ``publisher``
signed a listing for it with ``hub list``, which refuses an item of a private
project, an item it cannot find here, an eval whose verdicts do not verify, and
a title or tag the redactor would rewrite. ``report`` records a signed report
on a listing (any key); ``delist`` a signed delisting (a pinned ``moderator``
or the listing's signer). All three are held for good. ``records`` writes this
repository's hub records as one feed file; ``index`` builds the index from
feeds (and this repository's records) under this repository's pinned trust,
byte-identically on every rebuild; ``search`` reads an index. ``--json``
prints ``tine-cli-hub/1``; refusals carry ``hub.*`` command-level codes.
``index`` also reads checkpointed feeds and remembers delistings
(:mod:`opentine._hub_feeds`). ``verdicts|delist-verdict|export`` rewrite onto
the internal ``feed hub|report|export`` parsers (:mod:`opentine.commands.feed`, 0.99.10).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

SCHEMA = "tine-cli-hub/1"


def add_hub_parser(subparsers: argparse._SubParsersAction) -> None:
    from opentine._hub_records import KINDS

    parser = subparsers.add_parser("hub", help="Opt-in hub listings and the federated index")
    verbs = parser.add_subparsers(dest="hub_command", required=True)
    listing = verbs.add_parser("list", help="Sign a public listing of a run, eval or verdict")
    listing.add_argument("item", metavar="ITEM", help="A run or attestation oid (or - with --eval)")
    listing.add_argument("--kind", choices=KINDS, required=True, help="What is listed")
    listing.add_argument("--eval", dest="eval_dir", metavar="DIR", help="The eval folder listed")
    listing.add_argument("--title", required=True, help="The listing's title")
    listing.add_argument("--tag", action="append", default=[], metavar="TAG",
                         help="A tag to list it under (repeatable)")  # fmt: skip
    report = verbs.add_parser("report", help="Sign a report on a listing")
    delist = verbs.add_parser("delist", help="Sign a delisting (moderator or the publisher)")
    for verb in (report, delist):
        verb.add_argument("listing", metavar="LISTING", help="The listing's sha256: digest")
        verb.add_argument("--reason", required=True, help="Why, as recorded in the signed record")
        verb.add_argument("--feed", action="append", default=[], metavar="PATH",
                          help="A feed file the listing may be in (repeatable)")  # fmt: skip
    for verb in (listing, report, delist):
        verb.add_argument("--key", required=True, metavar="KEY", help="Ed25519 private key")
        verb.add_argument("--at", metavar="TIME", help="Signing time (default: now)")
    records = verbs.add_parser("records", help="Write this repository's hub records as a feed")
    index = verbs.add_parser("index", help="Build the hub index from feeds")
    index.add_argument("--feed", action="append", default=[], metavar="PATH",
                       help="A feed file to index (repeatable)")  # fmt: skip
    index.add_argument("--no-local", action="store_true", help="Ignore this repository's records")
    index.add_argument("--log-vkey", action="append", metavar="VKEY",
                       help="Pin a checkpointed feed's log key")  # fmt: skip
    for verb in (records, index):
        verb.add_argument("--output", metavar="PATH", help="Write here, not stdout")
        verb.add_argument("--force", action="store_true", help="Replace an existing --output")
    search = verbs.add_parser("search", help="Search a hub index")
    search.add_argument("text", nargs="?", default="", metavar="TEXT",
                        help="Words to look for (default: every listing)")  # fmt: skip
    search.add_argument("--index", dest="index_file", required=True, metavar="FILE",
                        help="The index file to search")  # fmt: skip
    search.add_argument("--kind", choices=KINDS, help="Only listings of this kind")
    search.add_argument("--tag", metavar="TAG", help="Only listings with this tag")
    for verb in (listing, report, delist, records, index, search):
        verb.add_argument("--repo", default=".", metavar="PATH", help="Repository")
        verb.add_argument("--json", action="store_true", help="Print a JSON object")


def _repo(path: str, required: bool = True) -> Any:
    from opentine._hub_records import HubError
    from opentine.repository import Repo

    try:
        return Repo.open(Path(path))
    except (OSError, ValueError, KeyError) as exc:
        if required:
            raise HubError("hub.no-repo", f"no repository at {path}") from exc
        return None


def _item(args: argparse.Namespace, repo: Any) -> tuple[str, str]:
    """``(item, digest)`` of what is listed, refusing what cannot be shown to be here."""
    from opentine._hub_records import HubError
    from opentine._intoto_results import outcome
    from opentine._lineage_trust import load_trust

    if args.kind == "eval":
        if not args.eval_dir:
            raise HubError("hub.no-item", "--kind eval lists the folder given with --eval")
        found = outcome(Path(args.eval_dir), load_trust(repo.path))
        broken = [f for f in found["failed"] if f.startswith("line:") or f == "eval:mixed"]
        if found["eval"] is None or broken or not found["rows"]:
            raise HubError("hub.no-item", "the eval's verdicts do not all verify")
        if any(f.startswith("untrusted:") for f in found["failed"]):
            raise HubError("hub.no-item", "a verdict signer is not a pinned eval signer")
        return found["eval"], "sha256:" + found["verdicts_sha256"]
    prefix = "run:sha256:" if args.kind == "run" else "attestation:sha256:"
    if not args.item.startswith(prefix):
        raise HubError("hub.no-item", f"a {args.kind} listing names a {prefix} oid")
    try:
        repo.get(args.item)
    except (KeyError, ValueError, OSError) as exc:
        raise HubError("hub.no-item", f"{args.item} is not in this repository") from exc
    return args.item, "sha256:" + args.item[len(prefix) :]


def _list(args: argparse.Namespace, repo: Any, key: Any, who: str) -> dict[str, Any]:
    from opentine import _hub_records as hr
    from opentine.redaction import redact_value
    from opentine.repository import _project_ref

    project = _project_ref.read(repo)
    if project is not None and project.get("visibility") != "public":
        raise hr.HubError("hub.private", "this repository's project is private: nothing here "
                          "may be listed")  # fmt: skip
    hr.check_signer(repo, who, hr.PUBLISHER)
    tags = sorted(set(args.tag))
    for text in (args.title, *tags):
        if redact_value(text) != text:
            raise hr.HubError("hub.redaction", "a title or tag holds text the redactor removes")
    item, digest = _item(args, repo)
    claim = {"convention": hr.LISTING, "kind": args.kind, "item": item, "digest": digest,
             "title": args.title, "tags": tags, "visibility": "public"}  # fmt: skip
    return {**hr.record(repo, claim, key, args.at), "item": item, "kind": args.kind}


def _listing_signer(args: argparse.Namespace, repo: Any) -> str | None:
    from opentine import _hub_index
    from opentine import _hub_records as hr

    payloads = hr.held(repo) + _hub_index.read_feeds([Path(p) for p in args.feed])[0]
    for payload in payloads:
        claim, signer = hr.opened(payload)
        if claim and claim["convention"] == hr.LISTING and hr.digest(payload) == args.listing:
            return signer
    return None


def _moderate(args: argparse.Namespace, repo: Any, key: Any, who: str) -> dict[str, Any]:
    from opentine import _hub_records as hr

    convention = hr.REPORT if args.hub_command == "report" else hr.DELIST
    owner = _listing_signer(args, repo)
    if owner is None:
        raise hr.HubError("hub.no-listing", f"no verifying listing {args.listing} here or in "
                          "--feed")  # fmt: skip
    if convention == hr.DELIST and who != owner:
        hr.check_signer(repo, who, hr.MODERATOR)
    claim = {"convention": convention, "listing": args.listing, "reason": args.reason}
    return {**hr.record(repo, claim, key, args.at), "listing": args.listing}


def _write(args: argparse.Namespace, data: bytes, row: dict[str, Any]) -> dict[str, Any]:
    from opentine._export_write import write_private
    from opentine.commands.flags import _require_output_slot

    if args.output:
        _require_output_slot(Path(args.output), args.force)
        write_private(Path(args.output), data)
        return {**row, "output": Path(args.output).as_posix()}
    if not args.json:
        sys.stdout.buffer.write(data)  # byte-exact: the same bytes --output writes
        sys.stdout.flush()
    return row


def _checkpointed(store: Path | None, snapshots: list, vkeys: list[str]) -> tuple[list, int]:
    """Hub records of checkpointed feeds; a refused feed is reported on stderr and counted."""
    from opentine import _hub_feeds
    from opentine.commands.feed import _vkeys

    payloads, refused = _hub_feeds.read_snapshots(store, snapshots, _vkeys(vkeys))
    for line in refused:
        print(f"hub index: refused {line}", file=sys.stderr)
    return payloads, len(refused)


def run_verb(args: argparse.Namespace) -> dict[str, Any]:
    from opentine import _hub_feeds, _hub_index
    from opentine import _hub_records as hr
    from opentine._key_hygiene import ed25519_private
    from opentine.kernel import canonical_json

    verb = args.hub_command
    if verb == "search":
        found = _hub_index.search(_hub_index.load(Path(args.index_file)), args.text, args.kind,
                                  args.tag)  # fmt: skip
        return {"entries": found}
    if verb == "index":
        repo = _repo(args.repo, required=False)
        store = Path(repo.path) if repo is not None else None
        publishers, moderators = _hub_index.trust(store)
        payloads, bad, snapshots = _hub_index.read_feed_files([Path(p) for p in args.feed])
        checked, refused = _checkpointed(store, snapshots, args.log_vkey or [])
        payloads += checked
        _hub_feeds.remember(store, payloads, publishers | moderators)  # kept for good
        payloads += _hub_feeds.remembered(store)
        if repo is not None and not args.no_local:
            payloads += hr.held(repo)
        index = _hub_index.build(payloads, publishers, moderators)
        row = {"entries": len(index["entries"]), "delisted": len(index["delisted"]),
               "unreadable_feeds": bad + refused}  # fmt: skip
        return _write(args, _hub_index.encode(index), row)
    repo = _repo(args.repo)
    if verb == "records":
        held = hr.held(repo)
        data = canonical_json({"entries": held}) + b"\n"
        return _write(args, data, {"records": len(held)})
    key = ed25519_private(args.key)
    who = hr.signer_of(key)
    return (_list if verb == "list" else _moderate)(args, repo, key, who)


def cmd_hub(args: argparse.Namespace) -> None:
    from opentine._hub_records import HubError
    from opentine._key_store import PassphraseUnavailable
    from opentine._signing_keys import SignatureError
    from opentine.commands.common import _terminal, console
    from opentine.commands.errors import error
    from opentine.commands.json import emit

    command = f"hub {args.hub_command}"
    try:
        row = run_verb(args)
    except HubError as exc:
        raise error(str(exc), 1, prefix=f"{command}: ", extra={"reason": exc.code}) from exc
    except (PassphraseUnavailable, SignatureError, OSError, ValueError, KeyError) as exc:
        raise error(exc, prefix=f"{command}: ") from exc
    if args.json:
        emit({"command": command, "schema": SCHEMA, "ok": True, **row})
        return
    if args.hub_command == "search":
        lines = [f"{e['kind']} {e['item']} {e['title']} ({e['listing']})" for e in row["entries"]]
    elif "digest" in row:
        lines = [f"{args.hub_command}: {row['digest']} ({row['oid']})"]
    elif "output" in row:
        lines = [f"wrote {row['output']}"]
    else:
        return  # the document already went to stdout
    for line in lines:
        console.print(_terminal(line), markup=False)


COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {"hub": cmd_hub}

__all__ = ["COMMANDS", "SCHEMA", "add_hub_parser", "cmd_hub", "run_verb"]
