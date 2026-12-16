"""Argparse wiring for the v3 repository subcommands, kept free of handlers."""

from __future__ import annotations

import argparse

from opentine._init_auto_cli import add_init_parser
from opentine._repo_cli_keys import add_key_args
from opentine.commands.json_agent import add_json
from opentine.commands.push_preview import add_push_parser
from opentine.commands.search_index import add_index_arguments


def add_repo_parsers(subparsers: argparse._SubParsersAction) -> None:
    from opentine.commands.git import add_git_parsers

    add_git_parsers(subparsers)
    add_init_parser(subparsers)  # 0.56: with --auto

    fsck = subparsers.add_parser("fsck", help="Verify every object, ref, and causal link")
    fsck.add_argument("--repo", default=".")
    fsck.add_argument("--shallow", action="store_true", help="Skip linked-object checks")
    fsck.add_argument("--budget", type=float, metavar="SECONDS", help="Stop cleanly after SECONDS")
    fsck.add_argument("--max-objects", type=int, metavar="N", help="Stop cleanly after N objects")

    log = subparsers.add_parser("repo-log", help="Show the v3 event ancestry")
    log.add_argument("ref", nargs="?", default="heads/main")
    log.add_argument("--repo", default=".")
    log.add_argument("--limit", type=int)

    show = subparsers.add_parser("repo-show", help="Render a v3 run from a ref or run oid")
    show.add_argument("ref", help="A ref name such as heads/main, or a run:sha256:… oid")
    show.add_argument("--repo", default=".")

    context = subparsers.add_parser("context", help="Show only an event's causal ancestors")
    context.add_argument("event_id", help="An event:sha256:… oid")
    context.add_argument("--repo", default=".")
    # 8 is the MCP context_slice default; the two surfaces must agree, because an
    # operator reproducing what an agent saw types this command.
    context.add_argument("--depth", type=int, default=8)

    diff = subparsers.add_parser("repo-diff", help="Semantically diff two v3 runs")
    for side in ("left", "right"):
        diff.add_argument(side, help="A ref name such as heads/main, or a run:sha256:… oid")
    diff.add_argument("--repo", default=".")
    diff.add_argument(
        "--exit-code",
        action="store_true",
        help="Exit 1 when the runs differ and 0 when they are identical, like git diff",
    )

    search = subparsers.add_parser(
        "repo-search",
        help="Search completed v3 runs (scans up to 100,000 objects; bound output with --limit)",
    )
    search.add_argument("query", nargs="?", default="", help="Text matched against run content")
    search.add_argument("--repo", default=".")
    # successful_only=True and limit=20 mirror MCP search_runs, so results reproduce.
    search.add_argument(
        "--limit", type=int, default=20, help="Maximum runs returned, 1-1000 (default 20)"
    )
    search.add_argument("--min-score", type=float, help="Keep runs scoring at least this")
    search.add_argument("--model", help="Keep runs whose model ids contain this substring")
    search.add_argument("--signed-only", action="store_true", help="Score by signed evals only")
    search.add_argument(
        "--include-unsuccessful",
        action="store_true",
        help="Also return non-completed runs (the default is completed runs only)",
    )
    add_index_arguments(search)

    # --json is purely additive on the read verbs: without it each renders as before.
    for readable in (log, show, context, diff, search):
        readable.add_argument(
            "--json", action="store_true", help="Emit a machine-readable JSON object instead"
        )

    _add_write_parsers(subparsers)
    _add_porcelain_parsers(subparsers)

    inspect = subparsers.add_parser("object", help="Inspect a verified v3 object")
    inspect.add_argument("object_id")
    inspect.add_argument("--repo", default=".")
    inspect.add_argument("--resolve-blobs", action="store_true")

    pack = subparsers.add_parser("pack", help="Write a deterministic object pack")
    pack.add_argument("--repo", default=".")
    pack.add_argument("--output", required=True)
    pack.add_argument("object_ids", nargs="*")

    migration = subparsers.add_parser(
        "migrate-v3", help="Import a v2 .tine artifact into a v3 repository"
    )
    migration.add_argument("source")
    migration.add_argument("--repo", default=".")
    migration.add_argument("--ref", default="heads/main")
    migration.add_argument(
        "--allow-unverified",
        action="store_true",
        help="Import even if the integrity check, or a signature check a key flag asked for, fails",
    )
    add_key_args(migration, signing=False)

    fetch = subparsers.add_parser("fetch", help="Fetch a verified pack from a remote")
    _remote_args(fetch, optional=True)
    fetch.add_argument("--ref", default="heads/main")
    fetch.add_argument("--all", action="store_true", help="Fetch from every configured remote")
    fetch.add_argument("--depth", type=int)
    fetch.add_argument(
        "--adopt-annotations",
        action="store_true",
        help="Also adopt the remote's tags/metadata for runs you already held",
    )
    fetch.add_argument("--repo", default=".")

    add_push_parser(subparsers, lambda push: _remote_args(push, optional=True))

    clone_parser = subparsers.add_parser("clone", help="Clone a remote v3 repository")
    _remote_args(clone_parser)
    clone_parser.add_argument("path")
    clone_parser.add_argument("--ref", default="heads/main")
    clone_parser.add_argument("--depth", type=int)
    add_json(clone_parser, "the clone's path (tine-cli-clone-1)")


def _add_write_parsers(subparsers: argparse._SubParsersAction) -> None:
    from opentine.commands.promote import add_signed_promote_args

    """The three mutating verbs plus ``repo-verify``, the reader of what they sign.

    Each takes a ref *or* a run oid as its target. ``promote`` deliberately has no
    ``--force``: ``--expected-old`` is the only way to move an existing promotion,
    so replacing a release gate always states which value is being replaced.
    """
    target = "A ref name such as heads/main, or a run:sha256:… oid"

    attest = subparsers.add_parser(
        "attest", help="Attach a claim to a run, signed when a key is given"
    )
    attest.add_argument("target", help=target)
    attest.add_argument(
        "--signer",
        required=True,
        help="Signer label; self-asserted unless a signing key binds it",
    )
    claim = attest.add_mutually_exclusive_group(required=True)
    claim.add_argument("--claim", help="The claim as a JSON object")
    claim.add_argument("--claim-file", help="Read the JSON object claim from this file")
    attest.add_argument(
        "--evidence",
        action="append",
        metavar="OID",
        help="An existing object id supporting the claim; repeatable",
    )

    evaluate = subparsers.add_parser("evaluate", help="Attach immutable evaluation scores to a run")
    evaluate.add_argument("target", help=target)
    evaluate.add_argument(
        "--evaluator",
        required=True,
        help="Evaluator label; self-asserted unless a signing key binds it",
    )
    evaluate.add_argument("--score", action="append", required=True, metavar="NAME=VALUE",
                          help="One finite numeric score; repeatable")  # fmt: skip

    promote = subparsers.add_parser("promote", help="CAS-update a promotions/<name> release gate")
    promote.add_argument("target", help=target)
    promote.add_argument("--name", help="The promotions/<name> to point at the run")
    add_signed_promote_args(promote)  # 0.58: --baseline LABEL, the signed promotion gate
    promote.add_argument(
        "--expected-old",
        help="The oid promotions/<name> currently holds; required to move an existing promotion",
    )

    # The reader of what the two verbs above sign. Prefixed because ``verify`` is a
    # legacy .tine verb; fail-closed on any key, --trust-embedded-key, or this flag.
    verify = subparsers.add_parser(
        "repo-verify", help="Verify the signatures on a run's attestations"
    )
    verify.add_argument("target", help=f"An attestation:sha256:… oid, or a {target[2:]}")
    verify.add_argument(
        "--require-signature",
        action="store_true",
        help="Exit non-zero unless every attestation carries a valid signature",
    )
    verify.add_argument("--signer", action="append", help="Gate on this signer (repeatable)")
    verify.add_argument("--claim", help="Gate on claims containing this JSON object")

    # No key => the byte-identical unsigned object. No --algorithm either: the
    # flag naming the key already names the algorithm.
    for signable in (attest, evaluate):
        add_key_args(signable, signing=True)
    add_key_args(verify, signing=False)

    for repo_arg in (attest, evaluate, promote, verify):
        repo_arg.add_argument("--repo", default=".")
        # On a write verb, emitted only after it succeeds; a refusal stays human
        # text on stderr with exit 1, and prints no JSON at all.
        repo_arg.add_argument(
            "--json", action="store_true", help="Emit a machine-readable JSON object instead"
        )


def _add_porcelain_parsers(subparsers: argparse._SubParsersAction) -> None:
    """The two lineage verbs, prefixed because ``fork``/``resume`` are legacy v2.

    ``--ref`` is required on both and has **no default**. The MCP tools confine a
    fork's ref to ``experiments/*`` because a fork's ref update is an
    unconditional overwrite driven by untrusted run content; the CLI is an
    operator surface and is deliberately not confined, so the safety here is that
    the destination is always stated rather than inherited from a default.
    """
    target = "A ref name such as heads/main, or a run:sha256:… oid"

    fork = subparsers.add_parser(
        "repo-fork", help="Fork a v3 run from an event onto a ref (v3 twin of tine fork)"
    )
    fork.add_argument("target", help=target)
    fork.add_argument("--from-event", required=True, metavar="OID", help="An event:sha256:… oid")
    fork.add_argument("--model", help="Override the model of the forked run")
    fork.add_argument("--prompt", help="Override the prompt of the forked run")
    fork.add_argument("--policy", help="Override the policy manifest, as a JSON object")

    resume = subparsers.add_parser(
        "repo-resume", help="Resume a v3 run at its last verified tip (v3 twin of tine resume)"
    )
    resume.add_argument("target", help=target)

    for lineage in (fork, resume):
        lineage.add_argument("--repo", default=".")
        lineage.add_argument(
            "--ref", required=True, help="The ref to point at the new run; required, no default"
        )
        # Emitted only after the write succeeds; a refusal stays human text + exit 1.
        lineage.add_argument(
            "--json", action="store_true", help="Emit a machine-readable JSON object instead"
        )


def _remote_args(parser: argparse.ArgumentParser, *, optional: bool = False) -> None:
    # fetch/push take a configured remote name, a URL, or nothing with --all.
    parser.add_argument("remote", nargs="?" if optional else None)
    parser.add_argument("--tenant")
    parser.add_argument(
        "--token", help="Bearer token (visible to ps and shell history; prefer --token-file)"
    )
    parser.add_argument("--token-file", metavar="PATH", help="Read the bearer token from PATH")
    parser.add_argument("--allow-insecure", action="store_true")
