"""``tine study trends [--json] [--export FILE]`` (0.72): capability trends by generation.

Reads the 0.58 lineage folder and the records it cites
(:mod:`opentine._trends_collect`), computes per-variant and per-generation
metrics with intervals (:mod:`opentine._trends`) and prints them. ``--export``
writes the inputs and the reported numbers as one canonical JSON file that
``opentine/data/trends/recompute.mjs`` (a browser or Node) and
:func:`opentine._trends.compute` recompute byte for byte.

``--sign-lengths FILE --key-file KEY --suite NAME`` signs a ``{item: minutes}`` map
as ``opentine.trends.task-lengths/1`` (:mod:`opentine._trends_lengths`) and
writes it to ``--task-lengths`` (default ``REPO/.tine/trends/task-lengths.json``).
See docs/TRENDS.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Callable
from pathlib import Path

from opentine import _safe_write
from opentine._lineage import MAX_BYTES, MAX_FILES
from opentine.commands.common import _terminal, console
from opentine.commands.errors import USAGE, error

SCHEMA = "tine-cli-trends/1"


def add_trends_parser(subparsers: argparse._SubParsersAction) -> None:
    from opentine._eval_stats import DEFAULT_RESAMPLES

    p = subparsers.add_parser("trends", help="Capability trends over lineage generations")
    p.add_argument("--repo", default=".", metavar="PATH", help="v3 repository")
    p.add_argument("--dir", metavar="DIR", help="Lineage folder (REPO/.tine/lineage)")
    p.add_argument("--loop", metavar="LOOP", help="Only this loop's variants")
    p.add_argument("--json", action="store_true", help="Machine-readable output")
    p.add_argument("--export", metavar="FILE", help="Write the recomputable export here")
    p.add_argument("--task-lengths", metavar="FILE",
                   help="Signed task lengths (REPO/.tine/trends/task-lengths.json)")  # fmt: skip
    p.add_argument("--alpha", default="0.05", help="Interval level (default 0.05)")
    p.add_argument("--seed", type=int, default=0, help="Resampling seed (0..2^53-1)")
    p.add_argument("--resamples", type=int, default=DEFAULT_RESAMPLES, metavar="N",
                   help=f"Bootstrap resamples (default {DEFAULT_RESAMPLES})")  # fmt: skip
    p.add_argument("--promotion-policy", metavar="TOML",
                   help="Also pin eval signers to this policy's eval_signers")  # fmt: skip
    p.add_argument("--fail-on-regression", action="store_true",
                   help="Exit 1 when a variant regresses against a parent")  # fmt: skip
    p.add_argument("--max-files", type=int, default=MAX_FILES, metavar="N",
                   help=f"Refuse a lineage folder over N files ({MAX_FILES})")  # fmt: skip
    p.add_argument("--max-bytes", type=int, default=MAX_BYTES, metavar="N",
                   help=f"Refuse a lineage folder over N bytes ({MAX_BYTES})")  # fmt: skip
    p.add_argument("--sign-lengths", metavar="FILE",
                   help="Sign this {item: minutes} JSON as task lengths and exit")  # fmt: skip
    p.add_argument("--key", metavar="KEY", help="Ed25519 key for --sign-lengths")
    p.add_argument("--suite", default="default", help="Suite name for --sign-lengths")
    p.add_argument("--dataset", metavar="DIGEST",
                   help="Eval dataset digest the lengths are for (--sign-lengths)")  # fmt: skip
    p.add_argument("--tracks", metavar="FILE",
                   help="Signed track registry (REPO/.tine/trends/tracks.json) (0.93)")  # fmt: skip
    p.add_argument("--sign-tracks", metavar="FILE",
                   help="Sign this track spec JSON as the track registry and exit")  # fmt: skip
    p.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")


def _lengths_path(args: argparse.Namespace) -> Path:
    from opentine._trends_lengths import DEFAULT

    return Path(args.task_lengths) if args.task_lengths else Path(args.repo) / DEFAULT


def _tracks_path(args: argparse.Namespace) -> Path:
    from opentine._track_registry import DEFAULT

    return Path(args.tracks) if args.tracks else Path(args.repo) / DEFAULT


def _sign_tracks(args: argparse.Namespace) -> dict:
    from opentine import _json_shallow
    from opentine._signing_keys import ed25519_private_from_file
    from opentine._track_registry import sign
    from opentine.promotion import _now

    if not args.key:
        raise error("trends --sign-tracks needs --key-file", USAGE, prefix="trends: ")
    spec = _json_shallow.loads(Path(args.sign_tracks).read_bytes())
    record = sign(spec, ed25519_private_from_file(args.key, signer=False), at=args.at or _now())
    path = _tracks_path(args)
    _safe_write.make_dir(path.parent)
    _safe_write.write_bytes(
        path, (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    return {"signed": path.as_posix(), "signer": record["signer"],
            "tracks": sorted(record["tracks"]), "baseline": record["baseline"]}  # fmt: skip


def _sign(args: argparse.Namespace) -> dict:
    from opentine._signing_keys import ed25519_private_from_file
    from opentine._trends_lengths import sign
    from opentine.promotion import _now

    if not (args.key and args.dataset):
        raise error("--sign-lengths needs --key-file and --dataset", USAGE, prefix="trends: ")
    lengths = json.loads(Path(args.sign_lengths).read_bytes().decode("utf-8"))
    record = sign(lengths, ed25519_private_from_file(args.key, signer=False), suite=args.suite,
                  dataset=args.dataset, at=args.at or _now())  # fmt: skip
    path = _lengths_path(args)
    _safe_write.make_dir(path.parent)
    _safe_write.write_bytes(
        path, (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    return {"signed": path.as_posix(), "suite": record["suite"], "signer": record["signer"],
            "items": len(record["lengths"])}  # fmt: skip


def export_bytes(export: dict) -> bytes:
    from opentine.kernel import canonical_json

    return canonical_json(export) + b"\n"


def report(args: argparse.Namespace) -> tuple[dict, dict]:
    """``(row, export)``: the printed result and the export it is computed from."""
    from opentine._eval_stats import check
    from opentine._lineage import read_folder
    from opentine._lineage_trust import status
    from opentine._trends import compute
    from opentine._trends_collect import collect, unchecked
    from opentine._trends_lengths import load
    from opentine.commands.lineage import _folder, trust

    check("paired-bootstrap", args.alpha, args.seed, args.resamples)
    if args.seed >= 2**53:
        raise ValueError("--seed must be below 2^53 (a browser reads it exactly)")
    files = read_folder(_folder(args), max_files=args.max_files, max_bytes=args.max_bytes)
    signers = trust(args)
    lengths = load(_lengths_path(args), Path(args.repo) / ".tine")
    export, excluded = collect(Path(args.repo), files, lengths=lengths, trust=signers,
                               alpha=args.alpha, seed=args.seed, resamples=args.resamples,
                               loop=args.loop)  # fmt: skip
    result = compute(export)
    from opentine._track_registry import load as registry
    from opentine._trends_awareness import reports
    from opentine._trends_tracks import tracks

    drift = tracks(files, export["variants"], registry(_tracks_path(args), Path(args.repo) /
                   ".tine"), export, reports(Path(args.repo)))  # fmt: skip
    export = {**export, "reported": result}
    row = {"signers": status(signers), "lengths": {k: lengths[k] for k in ("status", "suite",
           "signer", "dataset")}, "excluded": excluded,
           "unchecked": unchecked(export["variants"], excluded),
           "export_sha256": hashlib.sha256(export_bytes(export)).hexdigest(), **result,
           "tracks": drift}  # fmt: skip
    return row, export


def _text(row: dict) -> str:
    lines = [f"trends: {len(row['variants'])} variants in {len(row['generations'])} generations "
             f"(signers {row['signers']}, task lengths {row['lengths']['status']})"]  # fmt: skip
    for gen in row["generations"]:
        best = gen["best"]
        lead = f"best {best['variant'][:19]} score {best['score']}" if best else "no clean variant"
        if best and best["horizon_minutes"]:
            lead += f" horizon {best['horizon_minutes']} min"
        lines.append(f"  gen {gen['generation']}: {gen['variants']} variants, {lead}, "
                     f"{gen['regressions']} regressions, {gen['flagged']} flagged")  # fmt: skip
    for reg in row["regressions"]:
        lines.append(f"  REGRESSION {reg['variant']} vs {reg['parent']}: "
                     f"{', '.join(reg['metrics'])}")  # fmt: skip
    for code in row["flags"]:
        lines.append(f"  flag {code}")
    for gap in row["unchecked"]:
        lines.append(f"  UNCHECKED {gap['variant']}: {gap['code']}")
    drift = row["tracks"]
    lines.append(f"  tracks: registry {drift['registry']['status']}")
    for reg in drift["regressions"]:
        lines.append(f"  TRACK REGRESSION {reg['variant']} {reg['track']} vs {reg['against']} "
                     f"{reg['reference']}: {reg['delta']}")  # fmt: skip
    for gap in drift["unchecked"]:
        lines.append(f"  TRACK UNCHECKED {gap['variant']} {gap['track']}: {gap['code']}")
    return "\n".join(lines)


def cmd_trends(args: argparse.Namespace) -> None:
    from opentine._key_store import PassphraseUnavailable
    from opentine._signing_keys import SignatureError
    from opentine.commands.json import emit

    try:
        if args.sign_tracks:
            row, export = _sign_tracks(args), None
        elif args.sign_lengths:
            row, export = _sign(args), None
        else:
            row, export = report(args)
            if args.export:
                _safe_write.write_bytes(Path(args.export), export_bytes(export))
    except (PassphraseUnavailable, SignatureError, OSError, ValueError, KeyError) as exc:
        message = exc.args[0] if isinstance(exc, KeyError) and exc.args else exc
        raise error(message, prefix="trends: ") from exc
    if args.json:
        emit({"command": "trends", "schema": SCHEMA, **row})
    elif export is None and "items" not in row:
        console.print(_terminal(f"SIGNED {row['signed']} (tracks {', '.join(row['tracks'])})"),
                      markup=False)  # fmt: skip
    elif export is None:
        console.print(_terminal(f"SIGNED {row['signed']} ({row['items']} items)"), markup=False)
    else:
        console.print(_terminal(_text(row)), markup=False)
    # fail closed: a variant whose evidence is withheld, excluded or relabelled may hide one
    if export is None or not args.fail_on_regression:
        return
    drift = row["tracks"]  # 0.93: track drops and incomparable points fail closed too
    if row["regressions"] or row["unchecked"] or drift["regressions"] or drift["unchecked"]:
        raise SystemExit(1)


COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {"trends": cmd_trends}

__all__ = ["COMMANDS", "SCHEMA", "add_trends_parser", "cmd_trends", "export_bytes", "report"]
