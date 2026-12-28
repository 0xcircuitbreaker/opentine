"""``tine cost`` flags for OTLP metrics and the signed cost statement (0.44)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from opentine import _cost_export, _json_shallow, _safe_write
from opentine.commands.deprecated import SignKeyAction
from opentine.commands.errors import USAGE, VERIFICATION_FAILED, fail
from opentine.commands.json import emit
from opentine.commands.json_agent import wants_json


def add_cost_export_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--otlp", metavar="PATH", help="Write the cost aggregate as OTLP/JSON metrics ('-': stdout)"
    )
    parser.add_argument(
        "--statement", metavar="PATH", help="Write a tine-cost-statement/1 (with --key-file)"
    )
    parser.add_argument(
        "--key",
        "--sign-key",
        dest="sign_key",
        action=SignKeyAction,
        metavar="KEY",
        help="--statement: Ed25519 key file",
    )
    parser.add_argument("--signer", help="--statement: the signer name to record")
    parser.add_argument(
        "--verify-statement", metavar="PATH", help="Check a cost statement against this run"
    )
    parser.add_argument("--pubkey", help="--verify-statement: trusted Ed25519 public key")


def _write(args: argparse.Namespace, path: str, data: bytes) -> dict[str, Any]:
    """Write *data*; under ``--json`` ``-`` puts the document in the object instead."""
    if path == "-" and wants_json(args):
        return {"document": _json_shallow.loads_file(data)}
    if path == "-":
        sys.stdout.buffer.write(data)
        sys.stdout.flush()
    else:
        _safe_write.write_bytes(Path(path), data)
    return {"path": path}


def handle_cost_export(args: argparse.Namespace, run: Any) -> bool:
    """Act on the export flags; returns whether one was given (the table is skipped)."""
    otlp, out, check = (
        getattr(args, name, None) for name in ("otlp", "statement", "verify_statement")
    )
    if not (otlp or out or check):
        if getattr(args, "sign_key", None) or getattr(args, "pubkey", None):
            fail("--key-file needs --statement and --pubkey needs --verify-statement", USAGE)
        return False
    wrote: dict[str, Any] = {}
    if otlp:
        data = json.dumps(_cost_export.otlp_metrics(run), sort_keys=True).encode() + b"\n"
        wrote["otlp"] = _write(args, otlp, data)
    if out:
        if not getattr(args, "sign_key", None):
            fail("--statement is a signed document: pass --key-file KEY", USAGE)
        from opentine._signing_keys import ed25519_private_from_file

        try:
            key = ed25519_private_from_file(args.sign_key)
            doc = _cost_export.sign_statement(_cost_export.statement(run), key, args.signer)
        except (OSError, ValueError) as exc:
            fail(f"cannot sign the cost statement: {exc}", cause=exc)
        wrote["statement"] = _write(args, out, _cost_export.dumps(doc))
    if check:
        from opentine._signing_keys import ed25519_public_from_file

        try:
            public = ed25519_public_from_file(args.pubkey) if args.pubkey else None
            result = _cost_export.verify_statement(_cost_export.load(check), run, public)
        except (OSError, ValueError) as exc:
            fail(f"cannot check the cost statement: {exc}", VERIFICATION_FAILED, cause=exc)
        extra = wrote if wants_json(args) else {}
        print(json.dumps({"command": "cost verify-statement", **result, **extra}, sort_keys=True))
        if not result["ok"]:
            raise SystemExit(VERIFICATION_FAILED)
    elif wants_json(args):
        emit({"command": "cost export", "run_id": run.id, **wrote})
    return True
