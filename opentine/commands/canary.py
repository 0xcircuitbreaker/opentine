"""``tine dataset canary-add|canary-list|canary-check|contamination`` (0.60).

``canary-add TEXT --entropy-bits N --key-file KEY`` signs a canary registration
(:mod:`opentine._canary`); ``canary-list`` lists registrations without their
text; ``canary-check LENGTHS.json`` refuses a model that codes a counted canary
below its declared entropy (:mod:`opentine._canary_check`); ``canary-sign
LENGTHS.json --run RUN --key-file KEY`` signs a scorer's code lengths for that run
(what ``canary-check`` reads); ``contamination
HOLDOUT.jsonl --against CORPUS.jsonl`` reports exact-oid and MinHash 5-gram
near-duplicate leaks (:mod:`opentine._contamination`), and with
``--embedding-threshold T`` embedding near-duplicates too (0.74,
:mod:`opentine._contamination_embed`). Each exits 1 when it
refuses or finds a leak. ``tine safety integrity scan`` lives in ``_cli_integrity``.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from opentine import _json_shallow, _safe_write

SCHEMA = "tine-cli-canary/1"
VERBS = ("canary-add", "canary-list", "canary-check", "canary-sign", "contamination")


def add_canary_verbs(verbs: Any) -> None:
    add = verbs.add_parser("canary-add", help="Register a canary string with a declared entropy")
    add.add_argument("text", metavar="TEXT", help="The canary (one line, 8..4096 bytes)")
    add.add_argument("--entropy-bits", type=int, required=True, metavar="N",
                     help="Bits a model that never saw the canary needs to code it")  # fmt: skip
    add.add_argument("--holdout", metavar="NAME", help="The holdout the canary sits in")
    add.add_argument("--key", required=True, metavar="KEY", help="A dataset-role Ed25519 key")
    add.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
    listing = verbs.add_parser("canary-list", help="Registered canaries (never their text)")
    check = verbs.add_parser("canary-check", help="Refuse a model that codes a canary too cheaply")
    check.add_argument("lengths", metavar="LENGTHS.json", help="Per-canary code lengths in bits")
    check.add_argument("--margin-bits", type=int, default=0, metavar="M",
        help="Allow a canary this many bits below its declared entropy (default 0)")  # fmt: skip
    check.add_argument("--strict", action="store_true", help="Advisory findings block too")
    check.add_argument("--run", metavar="RUN", help="Require the lengths to name this scoring run")
    sign = verbs.add_parser("canary-sign", help="Sign a scoring run's canary code lengths")
    sign.add_argument(
        "lengths",
        metavar="LENGTHS.json",
        help='{"model": NAME, "lengths": [{"canary_sha256", "code_bits"}]}',
    )
    sign.add_argument("--run", required=True, metavar="RUN", help="The scoring run id")
    sign.add_argument("--key", required=True, metavar="KEY", help="A scorer-role Ed25519 key")
    sign.add_argument("--out", metavar="FILE", help="Default: LENGTHS.signed.json")
    sign.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
    cont = verbs.add_parser("contamination", help="Exact and near-duplicate holdout leaks")
    cont.add_argument("dataset", metavar="HOLDOUT.jsonl", help="The holdout to look for")
    cont.add_argument("--against", action="append", default=[], metavar="CORPUS.jsonl",
                      help="A training corpus to search (repeatable)")  # fmt: skip
    cont.add_argument("--threshold", type=float, default=0.8, help="5-gram Jaccard (default 0.8)")
    cont.add_argument("--embedding-threshold", type=float, metavar="T",
                      help="Also report embedding near-duplicates at cosine >= T")  # fmt: skip
    cont.add_argument("--embedding-backend", metavar="SPEC", help="hash (default) or MODULE:ATTR")
    for verb in (add, listing, check, sign, cont):
        verb.add_argument("--repo", default=".", metavar="PATH", help="Repository root")
        verb.add_argument("--json", action="store_true", help="Print a JSON object")


def _row(args: argparse.Namespace) -> dict[str, Any]:
    from opentine import _canary

    root = Path(args.repo)
    verb = args.dataset_command
    if verb == "canary-add":
        from opentine.commands.integrity import _key
        from opentine.promotion import _now

        row = _canary.register(root, _key(args), args.text, args.entropy_bits, args.holdout,
                               args.at or _now())  # fmt: skip
        return {"ok": True, "canary": _canary.public(row)}
    if verb == "canary-list":
        return {"ok": True, "canaries": [_canary.public(r) for r in _canary.load(root)]}
    if verb == "canary-check":
        from opentine._canary_check import check

        return check(root, Path(args.lengths), margin_bits=args.margin_bits, strict=args.strict,
                     run=args.run)  # fmt: skip
    if verb == "canary-sign":
        return _sign(args)
    from opentine import _contamination as cont
    from opentine._eval_dataset import read_jsonl

    if not args.against:
        raise ValueError("contamination needs --against CORPUS.jsonl")
    repo = None
    if (root / ".tine").is_dir():
        from opentine.repo import Repo

        repo = Repo.open(root)
    holdout, corpus = read_jsonl(Path(args.dataset)), cont.corpus_rows(args.against)
    row = cont.check(holdout, corpus, threshold=args.threshold, repo=repo)
    if args.embedding_threshold is not None:
        from opentine import _contamination_embed, _transcript_embed

        seen = frozenset(h["id"] for key in ("exact", "near", "chunked") for h in row[key])
        found = _contamination_embed.check(
            holdout,
            corpus,
            threshold=args.embedding_threshold,
            skip=seen,
            backend=_transcript_embed.load(args.embedding_backend),
        )
        row["embedding"] = found
        row["counts"]["embedding"] = len(found["near"])
        row["ok"] = row["ok"] and not found["near"]
    return row


def _sign(args: argparse.Namespace) -> dict[str, Any]:
    import hashlib
    import json

    from opentine._canary_check import read_lengths, sign_lengths
    from opentine.commands.integrity import _key
    from opentine.promotion import _now

    source = Path(args.lengths)
    try:
        lengths, model = read_lengths(_json_shallow.loads_file(source.read_bytes()))
    except ValueError as exc:
        raise ValueError(f"the lengths file does not parse: {exc}") from exc
    if not args.run:
        raise ValueError("--run names the scoring run the lengths come from")
    document = sign_lengths(_key(args), args.run, lengths, model, args.at or _now())
    data = json.dumps(document, sort_keys=True).encode("utf-8")
    out = Path(args.out) if args.out else source.with_name(f"{source.stem}.signed.json")
    _safe_write.write_bytes(out, data)
    return {"ok": True, "run": args.run, "model": model, "signer": document["signer"],
            "canaries": len(lengths), "out": out.as_posix(),
            "sha256": hashlib.sha256(data).hexdigest()}  # fmt: skip


def _say(verb: str, row: dict[str, Any]) -> list[str]:
    if verb == "canary-add":
        c = row["canary"]
        return [
            f"REGISTERED {c['canary_sha256']} ({c['entropy_bits']} bits) counted={c['counted']}"
        ]
    if verb == "canary-list":
        return [f"{c['canary_sha256']} {c['entropy_bits']} bits holdout={c['holdout']} "
                f"counted={c['counted']}" for c in row["canaries"]]  # fmt: skip
    if verb == "canary-check":
        head = "OK" if row["ok"] else "REFUSED"
        return [
            head,
            *(f"  {f['code']} {f['canary_sha256']}: {f['detail']}" for f in row["findings"]),
        ]
    if verb == "canary-sign":
        return [f"SIGNED {row['canaries']} lengths for {row['run']} -> {row['out']}"]
    head = "CLEAN" if row["ok"] else "CONTAMINATED"
    return [
        f"{head} {row['counts']}",
        *(f"  exact {e['id']} {e['oid']} in {', '.join(e['found_in'])}" for e in row["exact"]),
        *(f"  near {n['id']} ~ {n['found_in']} jaccard={n['jaccard']}" for n in row["near"]),
    ]


def cmd_canary(args: argparse.Namespace) -> None:
    from opentine._canary import CanaryError
    from opentine._eval_dataset import DatasetError
    from opentine._key_store import PassphraseUnavailable
    from opentine._signing_keys import SignatureError
    from opentine.commands.common import _terminal, console
    from opentine.commands.errors import error
    from opentine.commands.json import emit

    verb = args.dataset_command
    try:
        row = _row(args)
    except (CanaryError, DatasetError, PassphraseUnavailable, SignatureError, OSError,
            ValueError) as exc:  # fmt: skip
        raise error(exc, prefix=f"dataset {verb}: ") from exc
    if args.json:
        emit({"command": f"dataset {verb}", "schema": SCHEMA, **row})
    else:
        for line in _say(verb, row):
            console.print(_terminal(line), markup=False)
    if row.get("ok") is False:
        raise SystemExit(1)


__all__ = ["SCHEMA", "VERBS", "add_canary_verbs", "cmd_canary"]
