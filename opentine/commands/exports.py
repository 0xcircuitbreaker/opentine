"""``tine exports slsa|test-result|svr|upstream`` (0.95): standard attestation exports.

``tine export slsa|test-result|svr|upstream ...`` are spellings of these
(:func:`rewrite`). ``slsa TARGET --key KEY`` signs SLSA provenance v1 for a run
or a ``sha256:`` variant (:mod:`opentine._slsa_provenance`); ``test-result
EVAL_DIR`` and ``svr DECISION`` sign in-toto test-result and simple
verification result statements (:mod:`opentine._intoto_results`); each writes
one DSSE envelope line to ``--output`` or stdout, and with ``--verify FILE``
checks a written one instead: the signature, the signer's trust, and that the
recorded inputs still give the same statement. ``upstream`` pins a grader,
harness or scorer with its upstream SLSA provenance checked
(:mod:`opentine._upstream_pin`). ``--json`` prints ``tine-cli-exports/1``.
Refusals carry command-level codes (docs/EXPORTS.md).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from opentine.commands.exports_scores import SCORE_VERBS, add_score_verbs, cmd_scores

SCHEMA, VERBS = "tine-cli-exports/1", ("slsa", "test-result", "svr", "upstream", *SCORE_VERBS)


def rewrite(argv: list[str]) -> list[str]:
    """``tine export slsa ...`` -> ``tine exports slsa ...`` (a file named so keeps its meaning)."""
    if len(argv) >= 2 and argv[0] == "export" and argv[1] in VERBS and not Path(argv[1]).exists():
        return ["exports", *argv[1:]]
    if argv == ["exports"]:  # bare alias: same parser, usage and error as bare ``tine export``
        return ["export"]
    return argv


def _signed(verb: argparse.ArgumentParser) -> None:
    verb.add_argument("--key", metavar="KEY", help="Ed25519 private key that signs the export")
    verb.add_argument("--output", metavar="PATH", help="Write the envelope here, not stdout")
    verb.add_argument("--force", action="store_true", help="Replace an existing --output")
    verb.add_argument("--verify", dest="verify_file", metavar="FILE",
                      help="Check this envelope instead of signing")  # fmt: skip


def add_exports_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("exports", help="SLSA provenance, in-toto test-result, SVR")
    verbs = parser.add_subparsers(dest="exports_command", required=True)
    add_score_verbs(verbs)  # 0.99: hf-eval-results, eee
    slsa = verbs.add_parser("slsa", help="SLSA provenance v1 for a run or a lineage variant")
    slsa.add_argument("target", metavar="RUN|VARIANT", help="A .tine run, or a sha256: variant")
    slsa.add_argument("--lineage", metavar="DIR", help="Lineage folder (REPO/.tine/lineage)")
    slsa.add_argument("--eval", action="append", default=[], metavar="DIR",
                      help="An eval folder the subject was judged by (repeatable)")  # fmt: skip
    slsa.add_argument("--harness-manifest", metavar="FILE", help="Harness or scaffold manifest")
    slsa.add_argument("--upstream-pin", action="append", default=[], metavar="ID",
                      help="A verified upstream pin record (repeatable)")  # fmt: skip
    result = verbs.add_parser("test-result", help="in-toto test-result from an eval folder")
    result.add_argument("eval_dir", metavar="EVAL_DIR")
    svr = verbs.add_parser("svr", help="in-toto SVR from a signed promotion decision")
    svr.add_argument("decision", metavar="DECISION", help="A decision.json")
    svr.add_argument("--eval", action="append", default=[], metavar="DIR",
                     help="An eval the decision cites (repeatable)")  # fmt: skip
    for verb in (slsa, result, svr):
        _signed(verb)
    for verb in (result, svr):
        verb.add_argument("--pin", action="append", metavar="FPR",
                          help="With --verify: a trusted signer fingerprint")  # fmt: skip
    up = verbs.add_parser("upstream", help="Pin a grader/harness/scorer with upstream provenance")
    up.add_argument("--role", choices=("grader", "harness", "scorer"), help="What is pinned")
    up.add_argument("--subject", metavar="FILE", help="The pinned file")
    up.add_argument("--provenance", metavar="BUNDLE", help="Its SLSA provenance (DSSE/bundle)")
    up.add_argument("--policy", metavar="POLICY", help="Owner policy (opentine.upstream-policy/1)")
    up.add_argument("--key", metavar="KEY", help="Ed25519 key signing the pin")
    up.add_argument("--profile", choices=("rsi",), help="Require verification (as rsi)")
    up.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
    up.add_argument("--list", action="store_true", help="List pins instead of recording one")
    for verb in (slsa, result, svr, up):
        verb.add_argument("--repo", default=".", metavar="PATH", help="Repository")
        verb.add_argument("--json", action="store_true", help="Print a JSON object")


def _repo(path: str) -> Any:
    from opentine.repo import Repo

    try:
        return Repo.open(Path(path))
    except (OSError, ValueError, KeyError):
        return None  # no repository: no pinned roles, so a builder check refuses


def _key(args: argparse.Namespace) -> Any:
    from opentine._export_dsse import ExportError
    from opentine._key_hygiene import ed25519_private

    if not args.key:
        raise ExportError("export.no-key", "--key is required to sign an export")
    return ed25519_private(args.key)


def _optimizers(store: Any) -> tuple:
    from opentine.promotion.pins import roles

    return tuple((roles(store) or {}).get("optimizer", []))


def _builder(args: argparse.Namespace, repo: Any) -> Callable[[str], dict]:
    """The statement *args* name, as a function of the signer's fingerprint."""
    from opentine import _intoto_results as results
    from opentine import _slsa_provenance as slsa
    from opentine._export_dsse import ExportError
    from opentine._lineage_trust import load_trust
    from opentine.commands.common import _find_run

    verb, store = args.exports_command, (repo.path if repo is not None else None)
    if verb == "test-result":
        trust = load_trust(store)
        return lambda fpr: results.test_result(Path(args.eval_dir), fpr, trust)
    if verb == "svr":
        trust, optimizer = load_trust(store), _optimizers(store)
        return lambda fpr: results.svr(Path(args.decision), fpr, args.eval, trust, optimizer)
    extra = {"evals": args.eval, "harness": args.harness_manifest, "pins": args.upstream_pin,
             "repo": repo}  # fmt: skip
    if args.target.startswith("sha256:"):
        root = Path(args.repo) / ".tine" / "lineage"
        folder = Path(args.lineage) if args.lineage else root
        return lambda fpr: slsa.variant_statement(args.target, folder, fpr, **extra)
    path = _find_run(args.target)
    if not path:
        raise ExportError("slsa.subject-invalid", f"run not found: {args.target}")
    return lambda fpr: slsa.run_statement(path, fpr, **extra)


def _trusted(args: argparse.Namespace, repo: Any, fpr: str) -> None:
    from opentine._export_dsse import ExportError
    from opentine._key_roles_pin import granting
    from opentine._signing_pins import normalize_pins

    store = repo.path if repo is not None else None
    if fpr in _optimizers(store):
        raise ExportError("export.untrusted", f"{fpr} is an optimizer key: never trusted")
    if fpr in normalize_pins(args.pin):
        return
    for role in ("scorer", "policy"):
        if fpr in granting(store, role)[0]:
            return
    raise ExportError("export.untrusted", f"{fpr} is neither --pin-ned nor a pinned scorer or "
                      "policy key")  # fmt: skip


def _verify(args: argparse.Namespace, repo: Any, build: Callable) -> dict[str, Any]:
    from opentine import _intoto_results as results
    from opentine import _slsa_provenance as slsa
    from opentine._export_dsse import open_envelope, read_envelope, same_statement

    envelope = read_envelope(args.verify_file)
    store = repo.path if repo is not None else None
    if args.exports_command == "slsa":
        return {"verified": True, **slsa.verify(envelope, store, build)}
    kind = results.TEST_RESULT if args.exports_command == "test-result" else results.SVR
    given, fpr = open_envelope(envelope, (kind,))
    _trusted(args, repo, fpr)
    same_statement(given, build(fpr))
    return {"verified": True, "signer": fpr, "subject": given["subject"][0]}


def _sign(args: argparse.Namespace, repo: Any, build: Callable) -> dict[str, Any]:
    from opentine import _slsa_provenance as slsa
    from opentine._export_dsse import envelope_bytes, fingerprint, sign
    from opentine._export_write import write_private
    from opentine.commands.flags import _require_output_slot

    fpr = fingerprint(key := _key(args))
    if args.exports_command == "slsa":
        slsa.runner(repo.path if repo is not None else None, fpr)
    statement = build(fpr)
    data = envelope_bytes(sign(statement, key))
    row = {"signer": fpr, "predicate_type": statement["predicateType"],
           "subject": statement["subject"][0]}  # fmt: skip
    if args.output:
        _require_output_slot(Path(args.output), args.force)
        write_private(Path(args.output), data)
        return {**row, "output": Path(args.output).as_posix()}
    if not args.json:
        sys.stdout.buffer.write(data)  # byte-exact: the envelope line, nothing else
        sys.stdout.flush()
    return {**row, "envelope": data.decode("utf-8").rstrip("\n")}


def _upstream(args: argparse.Namespace, repo: Any) -> dict[str, Any]:
    from opentine._export_dsse import ExportError
    from opentine._upstream_pin import pin, pins
    from opentine.promotion import _now

    if repo is None:
        raise ExportError("upstream.no-repo", f"no repository at {args.repo}")
    if args.list:
        return {"pins": [{"record": r["oid"], "signer": r["signer"], "signed": r["signed"],
                          "pin": r["claim"]} for r in pins(repo)]}  # fmt: skip
    if not (args.role and args.subject):
        raise ExportError("upstream.usage", "--role and --subject name what is pinned")
    return pin(repo, role=args.role, subject=Path(args.subject),
               provenance=Path(args.provenance) if args.provenance else None,
               policy=Path(args.policy) if args.policy else None, key=_key(args),
               at=args.at or _now(), profile=args.profile)  # fmt: skip


def cmd_exports(args: argparse.Namespace) -> None:
    from opentine._export_dsse import ExportError
    from opentine._key_store import PassphraseUnavailable
    from opentine._signing_keys import SignatureError
    from opentine.commands.common import _terminal, console
    from opentine.commands.errors import VERIFICATION_FAILED, error
    from opentine.commands.json import emit

    verb = args.exports_command
    command, repo = f"exports {verb}", _repo(args.repo)
    if verb in SCORE_VERBS:
        return cmd_scores(args, repo)
    try:
        if verb == "upstream":
            row = _upstream(args, repo)
        else:
            build = _builder(args, repo)
            row = _verify(args, repo, build) if args.verify_file else _sign(args, repo, build)
    except ExportError as exc:
        code = VERIFICATION_FAILED if getattr(args, "verify_file", None) else 1
        raise error(str(exc), code, prefix=f"{command}: ", extra={"reason": exc.code}) from exc
    except (PassphraseUnavailable, SignatureError, OSError, ValueError, KeyError) as exc:
        raise error(exc, prefix=f"{command}: ") from exc
    if args.json:
        emit({"command": command, "schema": SCHEMA, "ok": True, **row})
        return
    if verb == "upstream":
        lines = [f"{p['record']} {p['pin']['role'] if p['pin'] else '?'} "
                 f"{p['pin']['status'] if p['pin'] else 'unreadable'}" for p in row["pins"]] \
            if args.list else [f"pinned {row['pin']['role']} {row['pin']['name']}: "
                               f"{row['pin']['status']}", *row["advisories"]]  # fmt: skip
    elif args.verify_file:
        lines = [f"verified: signed by {row['signer']}, statement recomputes"]
    elif "output" in row:
        lines = [f"wrote {row['predicate_type']} for {row['subject']['name']}: {row['output']}"]
    else:
        return  # the envelope already went to stdout
    for line in lines:
        console.print(_terminal(line), markup=False)


COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {"exports": cmd_exports}

__all__ = ["COMMANDS", "SCHEMA", "VERBS", "add_exports_parser", "cmd_exports", "rewrite"]
