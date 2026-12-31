"""``tine bundle``: share runs as one offline file or over a plain git remote."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from opentine import _bundle, _bundle_git, _bundle_share
from opentine.commands.errors import VERIFICATION_FAILED
from opentine.commands.json_agent import add_json, wants_json
from opentine.repo import Repo
from opentine.repository.store import _atomic_bytes


def _print(payload: dict, args: argparse.Namespace) -> None:
    """The report as bare JSON (always), or named by command under ``--json``."""
    if wants_json(args):
        payload = {"command": "bundle", "action": args.bundle_action, **payload}
    print(json.dumps(payload, indent=2, sort_keys=True))


def cmd_bundle(args: argparse.Namespace, console) -> None:
    action = args.bundle_action
    if action == "verify":
        checked = _bundle.verify(_bundle.read_file(args.file))
        report = {
            "bundle": checked.digest,
            "objects": checked.objects,
            "pack": checked.pack_id,
            "refs": checked.refs,
            "verified": True,
        }
        if checked.transparency:  # 0.44: embedded keys (TOFU); pin with verify --witnesses
            from opentine._transparency import check

            report["transparency"] = check(checked.transparency, checked.refs)
        report.update(_bundle_share.verified(checked, args))  # 0.46: tombstones, public copy
        _print(report, args)
        state = report.get("redacted_public", {}).get("state", "unchecked")
        if state == "unchecked" and (args.key_file or args.pubkey):
            print("tine: the key given checks a redacted-copy record, and this bundle has none "
                  "it applies to", file=sys.stderr)  # fmt: skip
            raise SystemExit(VERIFICATION_FAILED)
        if state == "failed":
            raise SystemExit(VERIFICATION_FAILED)
        return
    if action is None:
        raise ValueError("choose an action: create, verify, unbundle, push or fetch")
    repo = Repo.open(args.repo)
    if action == "create":
        if bool(args.refs) == bool(args.all):
            raise ValueError("name refs to bundle, or pass --all (not both)")
        if args.redacted_public:  # 0.46: one run's redacted copy and its signed record
            counts: dict[str, dict[str, int]] = {}
            data = _bundle_share.create_public(repo, args, counts)
        else:
            _bundle_share.refuse_keys(args)
            refs, fmt = args.refs or None, args.pack_format
            data = _bundle.create(repo, refs, pack_format=fmt, transparency=args.transparency)
        _atomic_bytes(Path(args.file), data)
        checked = _bundle.verify(data)
        report = {"bundle": checked.digest, "bytes": len(data), "refs": checked.refs}
        if checked.pack.startswith(b"TINEPACK6\0"):  # 0.99.15: which section HEC coded
            from opentine.repository._pack6_build import describe

            report["pack"] = describe(checked.pack)
        if args.redacted_public:  # per-object publication redaction counts
            report["redaction"] = _bundle_share.redaction_summary(counts)
        _print(report, args)
    elif action in ("unbundle", "import"):
        name = args.as_name or _bundle.namespace(Path(args.file).name)
        _print(_bundle.unbundle(repo, _bundle.read_file(args.file), name, force=args.force), args)
    elif action == "push":
        if bool(args.refs) and args.all:
            raise ValueError("name refs to push, or pass --all (not both)")
        from opentine._push_gate import Gate  # 0.45 pre-push redaction gate

        gate = Gate(repo, args.allow_unredacted)
        refs = args.refs or None
        _print(_bundle_git.push(repo, args.remote, refs, timeout=args.timeout, gate=gate), args)
    elif action == "fetch":
        name = args.as_name or _bundle.namespace(args.remote)
        rows = _bundle_git.fetch(repo, args.remote, name, force=args.force, timeout=args.timeout)
        _print(rows, args)
    else:
        raise ValueError("choose an action: create, verify, unbundle, push or fetch")


def add_bundle_parsers(sub: argparse._SubParsersAction) -> None:
    bundle = sub.add_parser(
        "bundle", help="Share runs as one verifiable file or over a plain git remote"
    )
    actions = bundle.add_subparsers(dest="bundle_action")
    create = actions.add_parser("create", help="Write refs and their objects to one file")
    create.add_argument("file", help="The bundle file to write")
    create.add_argument("refs", nargs="*", help="Refs to bundle (heads/NAME, tags/NAME, ...)")
    create.add_argument("--all", action="store_true", help="Every local ref except remotes/*")
    create.add_argument(
        "--pack-format",
        choices=("TINEPACK3", "TINEPACK5", "TINEPACK6"),
        default="TINEPACK3",
        help="TINEPACK5 is far smaller but needs opentine 0.37+ to read; TINEPACK6 "
        "(HEC, opt-in) needs opentine 0.81+ or the 0.99.15+ TS verifier; the JSON "
        "report's pack.section says whether HEC or plain zstd coded it "
        "(default: TINEPACK3)",
    )
    create.add_argument(
        "--transparency",
        action="store_true",
        help="Embed op-log and push receipts for the refs (needs opentine 0.44+ to read)",
    )
    _bundle_share.add_create_flags(create)
    verify = actions.add_parser("verify", help="Check a bundle's integrity without importing")
    verify.add_argument("file", help="The bundle file to verify")
    _bundle_share.add_verify_flags(verify)
    for verb in ("unbundle", "import"):
        imp = actions.add_parser(verb, help="Verify, then import into remotes/<name>/*")
        imp.add_argument("file", help="The bundle file to import")
        _import_args(imp)
    push = actions.add_parser("push", help="Store a bundle at refs/tine/bundle on a git remote")
    push.add_argument("remote", help="A git URL (https, ssh, file) or a local repository path")
    push.add_argument("refs", nargs="*", help="Refs to push (default: every local ref)")
    push.add_argument("--all", action="store_true", help="Every local ref (the default)")
    push.add_argument("--timeout", type=float, default=120.0,
                      help="Seconds a git command may take (default 120)")  # fmt: skip
    push.add_argument(
        "--allow-unredacted",
        metavar="REASON",
        help="Push even if bundled objects fail the redaction scan; REASON goes in the op log",
    )
    fetch = actions.add_parser("fetch", help="Fetch and import refs/tine/bundle from a git remote")
    fetch.add_argument("remote", help="A git URL (https, ssh, file) or a local repository path")
    fetch.add_argument("--timeout", type=float, default=120.0,
                       help="Seconds a git command may take (default 120)")  # fmt: skip
    _import_args(fetch)
    for parser in (create, verify, push):
        parser.add_argument("--repo", default=".")
    for parser in actions.choices.values():
        add_json(parser, "the bundle report (tine-cli-bundle-1)")


def _import_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--as", dest="as_name", metavar="NAME", help="Namespace under remotes/")
    parser.add_argument("--force", action="store_true", help="Allow non-fast-forward updates")
    parser.add_argument("--repo", default=".")


COMMANDS = {"bundle": cmd_bundle}

__all__ = ["COMMANDS", "add_bundle_parsers", "cmd_bundle"]
