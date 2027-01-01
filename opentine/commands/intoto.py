"""``tine export --format intoto`` and ``tine verify --attestation``.

Export writes a signed DSSE envelope (one ``.intoto.jsonl`` line) carrying an
in-toto Statement about the run -- see :mod:`opentine.intoto`. It needs an
Ed25519 key, ``--key-file`` or ``--agent NAME``: an unsigned in-toto
statement is a claim anyone can write, so none is produced.

Verify checks such a file against a run, fail-closed: the signature must verify
under ``--pubkey``, a ``--pin``-ned fingerprint, or ``--trust-embedded-key``
(trust-on-first-use of the ``did:key`` keyid, reported as ``verified-tofu``);
with both a key and pins, the key must be a pinned one; its recorded window
(``tine key revoke``) must accept it; and the run's digest must be the subject.
Anything else exits 1. HMAC keys are refused: DSSE here is Ed25519 only.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import NoReturn

from opentine import _key_lifecycle_verify as lifecycle
from opentine._signing_keys import SignatureError, ed25519_private_from_file
from opentine.commands.common import BRAND, _find_run, _terminal, console
from opentine.commands.errors import fail, note, run_not_found
from opentine.commands.flags import _require_output_slot, refuse_unhonoured
from opentine.commands.json import emit
from opentine.commands.json_agent import export_receipt, wants_json
from opentine.commands.sigstore import (
    EXPORT_DESTS,
    add_sigstore_export_args,
    add_sigstore_verify_args,
)

__all__ = ["add_intoto_export_args", "add_attestation_verify_args", "cmd_export_intoto",
           "cmd_verify_attestation", "export_intoto"]  # fmt: skip
#: ``--ed25519-key-file`` is ``--key-file`` on ``tine export`` (flag_names.RENAMED).
_NAMES = {"ed25519_key_file": "--key-file"}


def add_intoto_export_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--ed25519-key-file", metavar="PATH", help="--format intoto: sign with this Ed25519 key"
    )
    parser.add_argument(
        "--agent", metavar="NAME", help="--format intoto: sign with the key from keygen --agent"
    )
    add_sigstore_export_args(parser)


def add_attestation_verify_args(parser: argparse.ArgumentParser) -> None:
    text = "Check an in-toto/DSSE .intoto.jsonl attestation for this run"
    parser.add_argument("--attestation", metavar="FILE", help=text)
    add_sigstore_verify_args(parser)


def _fail(message: str, code: int = 1) -> NoReturn:
    fail(message, code)


def _signing_key(args: argparse.Namespace):
    key_file, agent = getattr(args, "ed25519_key_file", None), getattr(args, "agent", None)
    if key_file and agent:
        _fail("--key-file and --agent cannot be combined: one envelope, one key.", 2)
    if agent:
        from opentine._agent_keys import private_key_path

        key_file = str(private_key_path(agent))
    if not key_file:
        _fail("--format intoto needs a signing key: --key-file PATH or --agent NAME.")
    return ed25519_private_from_file(key_file)


def export_intoto(args: argparse.Namespace) -> bool:
    """Run ``--format intoto`` and return True; otherwise refuse its signing flags."""
    if args.format == "intoto":
        cmd_export_intoto(args)
        return True
    refuse_unhonoured(
        args, ("ed25519_key_file", "agent", *EXPORT_DESTS), mode="unless --format intoto",
        hint="They sign an in-toto attestation; other formats are unsigned.", names=_NAMES,
    )  # fmt: skip
    return False


def cmd_export_intoto(args: argparse.Namespace) -> None:
    refuse_unhonoured(
        args,
        ("endpoint", "compress", "allow_insecure"),
        mode="with --format intoto",
        hint="The attestation is one signed JSON line, written to stdout or --output.",
    )
    from opentine._export_write import unsafe_destination, write_private
    from opentine._graph_serde import verify_integrity
    from opentine._signing_v4_statement import statement_for
    from opentine.commands.sigstore import sign_for_export
    from opentine.core import Run

    output = Path(args.output) if args.output else None
    if output is None:
        refuse_unhonoured(
            args, ("force",), mode="without --output", hint="Stdout replaces nothing."
        )
    else:
        _require_output_slot(output, args.force)
        if reason := unsafe_destination(output):
            _fail(f"Refusing to export: {reason}: {output}")
    path = _find_run(args.run_id)
    if not path:
        run_not_found(args.run_id)
    try:
        if args.keyless:
            refuse_unhonoured(
                args, ("ed25519_key_file", "agent"), mode="with --keyless",
                hint="Keyless signs with an ephemeral key certified by Fulcio.", names=_NAMES,
            )  # fmt: skip
        else:
            key = _signing_key(args)
        integrity = verify_integrity(path)
        if not integrity.ok:  # never attest to bytes that are not what they claim
            raise ValueError(f"run fails integrity: {integrity.reason}")
        run = Run.load(path)
        statement = statement_for(run, integrity.actual, None if args.keyless else key)
        envelope = sign_for_export(args, statement, lambda: key)
    except (OSError, SignatureError, ValueError) as exc:
        _fail(f"Export failed: {exc}")
        return
    import json

    line = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
    if output is None:
        if wants_json(args):
            return emit(export_receipt(args, run_id=run.id, document=envelope))
        print(line)
        return
    try:
        write_private(output, (line + "\n").encode("ascii"))
    except OSError as exc:
        _fail(f"Export failed: {exc}")
    if wants_json(args):
        return emit(export_receipt(args, run_id=run.id, output=str(output)))
    console.print(f"[{BRAND}]# Exported[/] in-toto attestation [{BRAND}]to[/] {_terminal(output)}")


def _trust(args: argparse.Namespace):
    if getattr(args, "key_env", None) or getattr(args, "key_file", None):
        _fail("--attestation is Ed25519-signed: pass --pubkey, --pin or --trust-embedded-key.")
    from opentine._signing_pins import normalize_pins
    from opentine.signing import ed25519_public_from_file

    try:
        pins = normalize_pins(getattr(args, "pin", None))
        public = ed25519_public_from_file(args.pubkey) if getattr(args, "pubkey", None) else None
    except (OSError, SignatureError, ValueError) as exc:
        _fail(f"SIGNATURE FAILED cannot read the key: {exc}")
    trust_embedded = bool(getattr(args, "trust_embedded_key", False))
    if public is None and not pins and not trust_embedded:
        _fail("--attestation needs a trusted key: --pubkey, --pin or --trust-embedded-key.")
    return public, pins, trust_embedded


def _report(args, attestation, path, result, subject_error, receipt) -> None:
    receipt_ok = receipt is None or receipt.ok
    ok = result.ok and subject_error is None and receipt_ok
    if getattr(args, "json", False):
        from opentine._trust_policy import emit_for

        statement = result.statement or {}
        emit_for(args)(
            {
                "command": "verify",
                "attestation": str(attestation),
                "path": str(path) if path else None,
                "ok": ok,
                "signature": {
                    "status": result.status,
                    "reason": result.reason,
                    "keyid": result.keyid,
                    "key_fingerprint": result.key_fingerprint,
                    **({"lifecycle": result.lifecycle} if result.lifecycle else {}),
                },
                "subject": {"ok": result.ok and subject_error is None, "reason": subject_error},
                "receipt": receipt.as_json() if receipt is not None else None,
                "predicate_type": statement.get("predicateType"),
                "subject_digest": (statement.get("subject") or [{}])[0].get("digest"),
            }
        )
    elif ok:
        logged = (
            f" logIndex={receipt.log_index}" if receipt and receipt.status == "verified" else ""
        )
        logged += f" [yellow]({result.lifecycle['reason']})[/]" if result.lifecycle else ""
        console.print(
            f"[green]OK[/] {_terminal(attestation)} {result.status} "
            f"keyid={_terminal(result.keyid)} subject={_terminal(path)}{logged}"
        )
    else:
        reason = subject_error if result.ok else f"{result.status}: {result.reason}"
        if result.ok and subject_error is None:
            reason = f"receipt {receipt.status}: {receipt.reason}"
        note(f"[red]ATTESTATION FAILED[/] {_terminal(attestation)}: {_terminal(reason)}")
    if not ok:
        raise SystemExit(1)


def _check(args, document):
    """``(EnvelopeResult, ReceiptResult | None)`` for one envelope or bundle line."""
    from opentine._fulcio_verify import leaf_from_material
    from opentine.commands.sigstore import KEYLESS_DESTS, receipt_for, verify_keyless_cli
    from opentine.did_key import public_from_did
    from opentine.intoto import verify_envelope
    from opentine.sigstore_bundle import split

    envelope, material, entries = split(document)
    leaf = leaf_from_material(material)
    if leaf is not None:
        return verify_keyless_cli(args, envelope, leaf, entries, material)
    refuse_unhonoured(
        args, KEYLESS_DESTS, mode="for an attestation signed by a key",
        hint="They check a keyless (Fulcio certificate) attestation.",
    )  # fmt: skip
    public, pins, trust_embedded = _trust(args)
    result = verify_envelope(envelope, public_key=public, pins=pins, trust_embedded=trust_embedded)
    signer = public_from_did(result.keyid) if result.ok else None
    receipt = receipt_for(args, envelope, entries, signer)
    return lifecycle.envelope(result, receipt, args), receipt


def cmd_verify_attestation(args: argparse.Namespace) -> None:
    from opentine.intoto import EnvelopeResult, check_subject, read_envelopes

    path, receipt = _find_run(args.run_id), None
    try:
        envelopes = read_envelopes(args.attestation)
        if len(envelopes) != 1:
            raise ValueError(f"expected one envelope, found {len(envelopes)}")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        _trust(args)
        envelopes, result = [], EnvelopeResult(False, "error", f"cannot read attestation: {exc}")
    if envelopes:
        try:
            result, receipt = _check(args, envelopes[0])
        except ValueError as exc:
            result = EnvelopeResult(False, "error", f"cannot read attestation: {exc}")
    subject_error, fpr = None, result.key_fingerprint
    if result.ok:
        missing = f"run not found: {args.run_id}"
        subject_error = check_subject(result.statement, path, fpr) if path else missing
    _report(args, args.attestation, path, result, subject_error, receipt)
