"""``tine trust witness cosign|vkey`` (0.44, X33) and ``tine trust scitt verify --experimental``.

``witness cosign CHECKPOINT --log-vkey V --key-file KEY --name N [--proof P | --tiles DIR]``
checks the checkpoint against the pinned log key and the last one this witness
cosigned for that origin (``--state``), refuses a fork or rollback (exit 4),
and prints the checkpoint with a C2SP ``cosignature/v1`` line added
(``_witness``). ``witness vkey --key-file KEY --name N`` prints the witness's
verifier key for others to pin with ``verify --witness-vkey``.

0.45: ``witness serve --key-file KEY --name N --log-vkey V... [--listen HOST:PORT]``
runs the same decisions behind the C2SP tlog-witness HTTP endpoint
``POST /add-checkpoint`` (``_witness_http``), and ``witness submit CHECKPOINT
--url U... [--tiles DIR]`` collects cosignatures from running witnesses.

0.47, for operators of the hosted trust network (``_witness_ops``): ``serve``
takes ``--key-file`` more than once (each cosigns, the first is current: rotate by
adding the next key, then dropping the old one once verifiers pin both),
``--rate-limit N`` (requests per minute per client, default 60, 0 = off) and
answers ``GET /health`` and ``GET /keys`` (the vkeys to pin, current first).

0.49: ``witness doctor`` checks an operator's deployment (``_witness_doctor``).

``scitt verify STATEMENT --key PEM [--receipt R]... [--service-key PEM]``
checks a COSE_Sign1 signed statement and its receipts offline (``_scitt``); it
refuses to run without ``--experimental``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from opentine import _safe_write
from opentine.commands.common import BRAND, console
from opentine.commands.errors import USAGE, VERIFICATION_FAILED, fail

MAX_INPUT = 1 << 20


def _state_default() -> str:
    home = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return str(Path(home, "opentine", "witness"))


def add_witness_parsers(sub: Any) -> None:
    witness = sub.add_parser("witness", help="Cosign a log checkpoint consistent with the last")
    actions = witness.add_subparsers(dest="witness_command", required=True)
    cosign = actions.add_parser("cosign", help="Check consistency, then add a cosignature")
    cosign.add_argument("checkpoint", metavar="CHECKPOINT", help="Signed-note checkpoint file")
    cosign.add_argument("--log-vkey", required=True, help="Pinned log key (name+hash+key)")
    cosign.add_argument("--proof", metavar="FILE", help="Consistency proof JSON from the last")
    cosign.add_argument("--tiles", metavar="DIR", help="Local tile mirror to compute the proof")
    cosign.add_argument("--state", help="Witness state directory (default: XDG state dir)")
    cosign.add_argument("--out", metavar="FILE", help="Write the cosigned checkpoint here")
    vkey = actions.add_parser("vkey", help="Print this witness's verifier key")
    serve = actions.add_parser("serve", help="Serve the C2SP tlog-witness HTTP protocol")
    serve.add_argument("--log-vkey", action="append", required=True, help="A log to witness")
    serve.add_argument("--listen", default="127.0.0.1:0", help="HOST:PORT (default: free port)")
    serve.add_argument("--state", help="Witness state directory (default: XDG state dir)")
    serve.add_argument("--rate-limit", type=int, default=60, metavar="N",
                       help="Requests per minute per client (0: no limit)")  # fmt: skip
    doctor = actions.add_parser("doctor", help="Check a witness deployment (operators, 0.49)")
    doctor.add_argument("--log-vkey", action="append", required=True, help="A log witnessed")
    doctor.add_argument("--state", help="Witness state directory (default: XDG state dir)")
    doctor.add_argument("--registry", metavar="FILE", help="Witness-network registry to match")
    doctor.add_argument("--url", help="This witness's public base URL (GET /health, /keys)")
    submit = actions.add_parser("submit", help="Collect cosignatures from witnesses over HTTP")
    submit.add_argument("checkpoint", metavar="CHECKPOINT", help="Signed-note checkpoint file")
    submit.add_argument("--url", action="append", required=True, help="Witness base URL")
    submit.add_argument("--tiles", metavar="DIR", help="Local tile mirror for proofs")
    submit.add_argument("--out", metavar="FILE", help="Write the cosigned checkpoint here")
    submit.add_argument("--json", action="store_true", help="Emit a JSON object instead")
    from opentine.commands.witness_feed import add_witness_feed_parser

    add_witness_feed_parser(actions)  # 0.99: tine trust witness feed
    for parser in (cosign, vkey, serve, doctor):
        many = {"action": "append"} if parser in (serve, doctor) else {}
        parser.add_argument("--key", required=True, metavar="KEY", help="Ed25519 key file", **many)
        parser.add_argument("--name", required=True, help="Witness name (e.g. example.com/w1)")
        if parser is not serve:
            parser.add_argument("--json", action="store_true", help="Emit a JSON object instead")
    scitt = sub.add_parser("scitt", help="Verify SCITT signed statements offline (experimental)")
    scitt_actions = scitt.add_subparsers(dest="scitt_command", required=True)
    check = scitt_actions.add_parser("verify", help="Check a COSE_Sign1 statement and receipts")
    check.add_argument("statement", metavar="STATEMENT", help="COSE_Sign1 file (CBOR)")
    check.add_argument("--key", required=True, metavar="PEM", help="Issuer's pinned public key")
    check.add_argument("--receipt", action="append", default=[], metavar="FILE",
                       help="A transparency receipt to check (repeatable)")  # fmt: skip
    check.add_argument("--service-key", metavar="PEM", help="Transparency service public key")
    check.add_argument("--experimental", action="store_true", help="Required: interop unproven")
    check.add_argument("--json", action="store_true", help="Emit a JSON object instead")


def _read(path: str) -> bytes:
    with open(path, "rb") as handle:
        data = handle.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise ValueError(f"{path} exceeds {MAX_INPUT} bytes")
    return data


def cmd_witness(args: argparse.Namespace) -> None:
    from opentine import _witness
    from opentine._signing_keys import SignatureError, ed25519_private_from_file
    from opentine.repository._tlog_cosign import witness_vkey

    if args.witness_command == "submit":
        return _submit(args)
    if args.witness_command == "feed":
        from opentine.commands.witness_feed import cmd_witness_feed

        return cmd_witness_feed(args, _state_default())
    if args.witness_command == "doctor":
        from opentine._witness_doctor import cmd_doctor

        return cmd_doctor(args)
    try:
        if args.witness_command == "serve":
            return _serve(args, [ed25519_private_from_file(path) for path in args.key])
        key = ed25519_private_from_file(args.key)
        if args.witness_command == "vkey":
            vkey = witness_vkey(args.name, key.public_key().public_bytes_raw())
            print(json.dumps({"vkey": vkey}) if args.json else vkey)
            return
        proof = _witness.load_proof(Path(args.proof)) if args.proof else None
        tiles = Path(args.tiles) if args.tiles else None
        state = Path(args.state or _state_default())
        note = _read(args.checkpoint)
    except (OSError, SignatureError, ValueError) as exc:
        fail(exc, prefix="tine trust witness: ", cause=exc)
    try:
        result = _witness.witness(
            note, args.log_vkey, key, args.name, state, proof=proof, tiles=tiles
        )
    except (OSError, ValueError) as exc:
        fail(exc, VERIFICATION_FAILED, prefix="tine trust witness: ", cause=exc)
    if args.out:
        _safe_write.write_text(Path(args.out), result["checkpoint"], encoding="utf-8")
    if args.json:
        print(json.dumps(result, sort_keys=True))
    elif args.out:
        console.print(f"[{BRAND}]# Cosigned[/] {result['origin']} at size {result['size']}")
    else:
        print(result["checkpoint"], end="")


def _serve(args: argparse.Namespace, keys: list[Any]) -> None:
    from opentine import _witness_http
    from opentine._witness_ops import Operator
    from opentine.repository._tlog_note import parse_vkey

    host, _, port = args.listen.rpartition(":")
    logs = {parse_vkey(v)[0]: v for v in args.log_vkey}
    state = Path(args.state or _state_default())
    operator = Operator(keys, args.name, logs, state, rate_limit=args.rate_limit)
    server = _witness_http.make_server(
        (host or "127.0.0.1", int(port)), logs, keys, args.name, state, operator=operator
    )
    bound_host, bound_port = server.server_address[:2]
    print(f"listening on http://{bound_host}:{bound_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _submit(args: argparse.Namespace) -> None:
    from opentine import _witness_http
    from opentine.repository._tlog import LogError

    try:
        note = _read(args.checkpoint)
        tiles = Path(args.tiles) if args.tiles else None
        cosigned, errors = _witness_http.gather(args.url, note, tiles)
    except (OSError, LogError) as exc:
        fail(exc, prefix="tine trust witness submit: ", cause=exc)
    if args.out:
        _safe_write.write_bytes(Path(args.out), cosigned)
    if args.json:
        print(json.dumps({"checkpoint": cosigned.decode(), "errors": errors}, sort_keys=True))
    elif not args.out:
        print(cosigned.decode(), end="")
    for url, error in sorted(errors.items()):
        print(f"tine trust witness submit: {url} refused: {error}", file=sys.stderr)
    if len(errors) == len(args.url):
        fail("no witness cosigned", VERIFICATION_FAILED, prefix="tine trust witness submit: ")


def cmd_scitt(args: argparse.Namespace) -> None:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    from opentine import _scitt

    if not args.experimental:
        fail("SCITT verification is experimental; pass --experimental", USAGE)
    try:
        key = load_pem_public_key(_read(args.key))
        service = load_pem_public_key(_read(args.service_key)) if args.service_key else None
        receipts = [_read(path) for path in args.receipt]
        data = _read(args.statement)
    except (OSError, ValueError) as exc:
        fail(exc, prefix="tine trust scitt: ", cause=exc)
    try:
        result = _scitt.verify_statement(data, key, service_key=service, receipts=receipts)
    except ValueError as exc:
        fail(exc, VERIFICATION_FAILED, prefix="tine trust scitt verify: ", cause=exc)
    if args.json:
        print(json.dumps(result, sort_keys=True, default=repr))
        return
    console.print(f"[{BRAND}]# Verified[/] SCITT statement (experimental)")
    console.print(f"  issuer: {result['issuer']!r}  subject: {result['subject']!r}")
    for receipt in result["receipts"]:
        console.print(f"  receipt: leaf {receipt['leaf_index']} of {receipt['tree_size']}")


COMMANDS = {"scitt": cmd_scitt, "witness": cmd_witness}

__all__ = ["COMMANDS", "add_witness_parsers", "cmd_scitt", "cmd_witness"]
