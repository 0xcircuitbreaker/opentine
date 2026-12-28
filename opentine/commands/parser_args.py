"""Flags of ``tine verify`` and ``tine sign``, and the run filters ``ls`` and ``stats`` share."""

from __future__ import annotations

import argparse

from opentine.commands.keyless import add_sign_keyless_args


def add_verify_parser(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    verify = sub.add_parser("verify", help="Verify integrity and optionally authenticity")
    verify.add_argument("run_id", help="A .tine file, or an id under .tine_runs")
    verify.add_argument("--key-env", help="Environment variable holding the HMAC key")
    verify.add_argument("--key-file", help="File holding the HMAC key (never a public key)")
    verify.add_argument("--pubkey", help="File holding a trusted Ed25519 public key")
    verify.add_argument("--require-signature", action="store_true",
                        help="Fail unless the run carries a valid signature")  # fmt: skip
    verify.add_argument("--trust-embedded-key", action="store_true",
        help="Trust the signature's own Ed25519 key (TOFU; the key is self-asserted)")  # fmt: skip
    verify.add_argument(
        "--pin",
        action="append",
        metavar="FINGERPRINT",
        help="Trust the embedded Ed25519 key only if its sha256 fingerprint is this (repeatable)",
    )
    return verify


def add_sign_parser(sub: argparse._SubParsersAction) -> None:
    sign = sub.add_parser("sign", help="Sign a legacy .tine artifact")
    sign.add_argument("run_id", help="The run to sign: a .tine file, or an id")
    sign.add_argument("--algorithm", choices=("hmac-sha256", "ed25519"), default="hmac-sha256",
        help="hmac-sha256 (default; a shared secret) or ed25519 (a key pair)")  # fmt: skip
    sign.add_argument("--key-env", help="Environment variable holding the HMAC key")
    sign.add_argument("--key-file", help="File holding the HMAC key")
    sign.add_argument("--ed25519-key-file", help="File holding an Ed25519 private key")
    sign.add_argument("--key-id", help="Key identifier recorded inside the signature")
    sign.add_argument("--signer", help="Signer label recorded inside the signature")
    sign.add_argument("--save", help="Write the signed run here instead of over the original")
    # Distinct from --force, which means "sign despite a failed integrity check".
    # One flag cannot mean both, or overwriting a file silently waives tamper detection.
    sign.add_argument(
        "--overwrite", action="store_true", help="Replace an existing --save destination"
    )
    sign.add_argument("--force", action="store_true",
                      help="Sign although the integrity check fails")  # fmt: skip
    add_sign_keyless_args(sign)  # 0.74: tine sign --keyless


def _add_filter_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--tag", action="append", default=[],
                        help="Only runs with this tag (repeatable; all must match)")  # fmt: skip
    parser.add_argument("--model", help="Only runs whose model contains this text")
    parser.add_argument("--status", help="Only runs with this status")
    parser.add_argument("--cost-min", type=float, help="Only runs that cost at least this many USD")
    parser.add_argument("--cost-max", type=float, help="Only runs that cost at most this many USD")
    parser.add_argument("--since", help="Only runs created since this date (YYYY-MM-DD)")
    parser.add_argument("--until", help="Only runs created before this date (YYYY-MM-DD, midnight)")
    parser.add_argument("--grep", action="append", default=[],
                        help="Only runs containing this text (repeatable)")  # fmt: skip


__all__ = ["_add_filter_args", "add_sign_parser", "add_verify_parser"]
