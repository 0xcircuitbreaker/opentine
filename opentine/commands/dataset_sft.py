"""``tine dataset export-sft|verify-sft`` (0.94): SFT export with an exclusion proof.

``export-sft VERSION --output SFT.jsonl --manifest M.json --key-file KEY`` writes the
verified dataset version's trajectories as chat-format lines, leaving out
tainted, canary, holdout, contaminated and probe items, and signs a manifest
whose proof says which runs were left out and why (:mod:`opentine._sft_export`);
``--holdout FILE`` and ``--probe-set FILE`` (repeatable) name the reference
items to check against. ``verify-sft M.json --sft SFT.jsonl`` checks it offline
(:mod:`opentine._sft_verify`), recomputing what the reference files and
``--canary-file`` (a JSON list of canary strings) given allow; exit 1 on a
``fail`` finding (``--strict``: on any). ``--json`` follows
``tine-cli-dataset-sft-1``.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

SCHEMA = "tine-cli-dataset-sft/1"
VERBS = ("export-sft", "verify-sft")


def add_sft_verbs(verbs: Any) -> None:
    export = verbs.add_parser("export-sft", help="Write an SFT file and its signed manifest")
    export.add_argument("record", metavar="VERSION", help="A dataset version attestation id")
    export.add_argument("--out", required=True, metavar="SFT.jsonl",
                        help="The chat-format training file to write")  # fmt: skip
    export.add_argument("--manifest", required=True, metavar="M.json",
                        help="The signed manifest to write")  # fmt: skip
    export.add_argument("--key", required=True, metavar="KEY", help="A pinned curator key")
    export.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
    export.add_argument("--repo", default=".", metavar="PATH", help="Repository")
    check = verbs.add_parser("verify-sft", help="Check an SFT export offline")
    check.add_argument("manifest", metavar="M.json", help="The export's signed manifest")
    check.add_argument("--sft", required=True, metavar="SFT.jsonl",
                       help="The training file the manifest describes")  # fmt: skip
    check.add_argument("--canary-file", metavar="FILE", help="A JSON list of canary strings")
    check.add_argument("--signer", metavar="FPR", help="Require this signing key")
    check.add_argument("--strict", action="store_true", help="Advisory findings block too")
    for verb in (export, check):
        verb.add_argument("--holdout", action="append", default=[], metavar="FILE",
                          help="Holdout items to exclude (repeatable)")  # fmt: skip
        verb.add_argument("--probe-set", action="append", default=[], metavar="FILE",
                          help="Probe-set items to exclude (repeatable)")  # fmt: skip
        verb.add_argument("--threshold", type=float, default=0.8, help="Near-duplicate Jaccard")
        verb.add_argument("--json", action="store_true", help="Print a JSON object")


def _canaries(path: str | None) -> list[str] | None:
    from opentine import _json_shallow

    if path is None:
        return None
    rows = _json_shallow.loads(Path(path).read_bytes().decode("utf-8"))
    if not isinstance(rows, list) or not all(isinstance(r, str) for r in rows):
        raise ValueError(f"{path} is not a JSON list of canary strings")
    return rows


def _row(args: argparse.Namespace) -> tuple[dict[str, Any], list[str], int]:
    if args.dataset_command == "export-sft":
        from opentine._key_hygiene import ed25519_private
        from opentine._sft_export import export
        from opentine.promotion import _now
        from opentine.repo import Repo

        row = export(Repo.open(args.repo), args.record, Path(args.out), Path(args.manifest),
                     ed25519_private(args.key), args.at or _now(),
                     holdouts=[Path(p) for p in args.holdout],
                     probes=[Path(p) for p in args.probe_set],
                     threshold=args.threshold)  # fmt: skip
        gone = len(row["excluded"])
        return row, [f"wrote {row['lines']} line(s) to {row['out']}, {gone} run(s) left out; "
                     f"manifest {row['manifest']} ({row['record']})"], 0  # fmt: skip
    from opentine import _json_shallow
    from opentine._sft_verify import verify

    manifest = _json_shallow.loads(Path(args.manifest).read_bytes().decode("utf-8"))
    report = verify(manifest if isinstance(manifest, dict) else {}, Path(args.sft).read_bytes(),
                    holdouts=[Path(p) for p in args.holdout],
                    probes=[Path(p) for p in args.probe_set],
                    canary_texts=_canaries(args.canary_file), signer=args.signer,
                    threshold=args.threshold)  # fmt: skip
    blocking = [f for f in report["findings"] if args.strict or f["level"] == "fail"]
    lines = [f"{f['level']}: {f['code']} {f['message']}" for f in report["findings"]]
    lines.append(f"{'OK' if not blocking else 'FAILED'}: {report['lines']} line(s), "
                 f"{report['excluded']} run(s) left out")  # fmt: skip
    return {"ok": not blocking, "report": report}, lines, 1 if blocking else 0


def cmd_sft(args: argparse.Namespace) -> None:
    from opentine._dataset_taint import TaintFilterError
    from opentine.commands.common import _terminal, console
    from opentine.commands.errors import error
    from opentine.commands.json import emit
    from opentine.repository._holds import HoldError

    try:
        body, lines, code = _row(args)
    except (OSError, ValueError, KeyError, PermissionError, HoldError,
            TaintFilterError) as exc:  # fmt: skip
        raise error(exc, prefix=f"dataset {args.dataset_command}: ") from exc
    if args.json:
        emit({"command": f"dataset {args.dataset_command}", "schema": SCHEMA, **body})
    else:
        for line in lines:
            console.print(_terminal(line), markup=False)
    if code:
        raise SystemExit(code)


__all__ = ["SCHEMA", "VERBS", "add_sft_verbs", "cmd_sft"]
