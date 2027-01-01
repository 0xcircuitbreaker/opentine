"""``tine keygen``: an Ed25519 keypair, or with ``--hmac`` a strong shared secret.

The private half goes to a file. It used to be printed whenever ``--output`` was
left off, and a seed on stdout is a seed in a CI log; printing it now takes an
explicit ``--stdout``. ``--hmac`` writes 32 random bytes as 64 hex characters --
the key ``--key-file`` / ``--key-env`` read -- because the 16-byte HMAC floor
alone let ``passwordpassword`` sign, and nothing made a good key.
"""

from __future__ import annotations

import argparse
import secrets
from pathlib import Path

from opentine import _safe_write
from opentine._canon import atomic_write_text
from opentine.commands.common import _terminal, console
from opentine.commands.errors import REFUSED, USAGE, fail
from opentine.commands.flags import refuse_unhonoured
from opentine.commands.json import emit
from opentine.commands.json_agent import add_document_json, wants_json
from opentine.signing import SignatureError, generate_ed25519

HMAC_KEY_BYTES = 32


def _refuse(message: str) -> None:
    fail(message, kind=REFUSED)


def _misuse(message: str) -> None:
    """A flag combination keygen cannot honour: usage (exit 2), not a refusal."""
    fail(message, USAGE)


def _refuse_flags(args: argparse.Namespace) -> None:
    if not args.out and not args.pub:
        # Keys printed to stdout replace no file, so --force would be accepted and
        # never consulted. Same shape as `sign --overwrite` without --save.
        refuse_unhonoured(
            args,
            ("force",),
            mode="without --output or --pub",
            hint="Keys printed to stdout replace no file; pass --output PATH to write one.",
        )
    if getattr(args, "hmac", False) and args.pub:
        _misuse("--pub has no effect with --hmac: an HMAC key is one shared secret.")
    if getattr(args, "unencrypted", False) and (getattr(args, "hmac", False) or not args.out):
        _misuse("--unencrypted has no effect without an Ed25519 key from --output or --agent.")
    if getattr(args, "stdout", False) and args.out:
        _misuse("--stdout and --output cannot be combined: the private key goes to one place.")
    if getattr(args, "stdout", False) and getattr(args, "json", False):
        _misuse("--json never holds a private key: pass --output PATH, or --stdout without --json.")
    if not args.out and not getattr(args, "stdout", False):
        _refuse(
            "Pass --output PATH to write the private key (mode 0600), or --stdout to print it; "
            "a key printed by default ends up in terminal scrollback and CI logs."
        )


def _claim(force: bool, *paths: str | None) -> None:
    """Refuse to replace an existing key without --force, or one file with both halves."""
    named = [path for path in paths if path]
    if len(named) == 2 and Path(named[0]) == Path(named[1]):
        # Writing the seed and then the public key to one path leaves only the
        # public key: the private half is destroyed and the command still exits 0.
        _misuse("--output and --pub must name different files.")
    # Silently overwriting a private key destroys the only copy of a signing
    # identity, and every artifact it signed becomes unverifiable.
    for existing in named:
        if Path(existing).exists() and not force:
            _refuse(f"{existing} already exists; pass --force.")


def _agent_paths(args: argparse.Namespace) -> None:
    """``--agent NAME``: the key goes to this user's agent-key directory, nowhere else."""
    from opentine._agent_keys import key_paths

    if args.out or args.pub or args.stdout or args.hmac:  # --unencrypted is allowed
        _misuse(
            "--agent writes its own files: it cannot be combined with "
            "--output/--pub/--stdout/--hmac."
        )
    try:
        private, public = key_paths(args.agent)
    except ValueError as exc:
        _refuse(str(exc))
    _safe_write.make_dir(private.parent, mode=0o700)
    args.out, args.pub = str(private), str(public)


def _write_private(args: argparse.Namespace, seed: str) -> None:
    """The seed as encrypted PKCS#8 (0.41), or legacy hex with ``--unencrypted``."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from opentine._key_store import PassphraseUnavailable, write_private

    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))
    try:
        write_private(args.out, private, plaintext=getattr(args, "unencrypted", False))
    except PassphraseUnavailable as exc:
        _refuse(f"{exc}; or pass --unencrypted for a legacy plaintext key")


def _emit(algorithm: str, **body: str | None) -> None:
    """Where the new key went and its public half; never the private one (JSON gets logged)."""
    emit({"command": "keygen", "algorithm": algorithm,
          **{name: value for name, value in body.items() if value is not None}})  # fmt: skip


def _report(args: argparse.Namespace, target_pub: str, public: str) -> None:
    """Where both halves went, and the id that names the key in a pin."""
    from opentine._signing_pins import key_fingerprint

    if args.out:
        kind = "unencrypted" if getattr(args, "unencrypted", False) else "encrypted"
        console.print(f"Wrote the {kind} private key to {_terminal(args.out)}", soft_wrap=True)
    console.print(f"Wrote the public key to {_terminal(target_pub)}", soft_wrap=True)
    console.print(f"key id {key_fingerprint(bytes.fromhex(public))}", soft_wrap=True)


def cmd_keygen(args: argparse.Namespace) -> None:
    if getattr(args, "agent", None):
        _agent_paths(args)
    _refuse_flags(args)
    if getattr(args, "hmac", False):
        _claim(args.force, args.out)
        secret = secrets.token_hex(HMAC_KEY_BYTES)
        if args.out:
            # newline="": key files are read as bytes minus one "\n", so a
            # Windows "\r\n" would make "\r" part of the key.
            atomic_write_text(args.out, secret + "\n", fsync=True, mode=0o600, newline="")
            if wants_json(args):
                return _emit("hmac-sha256", path=args.out)
            console.print(f"Wrote a {HMAC_KEY_BYTES}-byte HMAC key to {_terminal(args.out)}")
        else:
            console.print(f"hmac key (hex): {secret}")
        return
    try:
        seed, public = generate_ed25519()
    except SignatureError as exc:
        _refuse(str(exc))
    target_pub = args.pub or (args.out + ".pub" if args.out else None)
    _claim(args.force, args.out, target_pub)
    if args.out:
        _write_private(args, seed)
    elif not wants_json(args):
        console.print(f"private (seed hex): {seed}")
    if target_pub:
        atomic_write_text(target_pub, public + "\n")
    if wants_json(args):
        _emit("ed25519", path=args.out, public_path=target_pub, public=public)
    elif not target_pub:
        console.print(f"public (hex): {public}")
    else:
        _report(args, target_pub, public)


def add_keygen_parser(sub) -> None:
    keygen = sub.add_parser("keygen", help="Generate an Ed25519 keypair, or an HMAC key")
    keygen.add_argument("--out", help="Write the private key here (mode 0600)")
    keygen.add_argument("--pub", help="Write the public key here")
    keygen.add_argument("--force", action="store_true", help="Overwrite an existing key file")
    keygen.add_argument("--hmac", action="store_true", help="A 32-byte HMAC key, as hex")
    keygen.add_argument("--stdout", action="store_true", help="Print the private key instead")
    keygen.add_argument(
        "--unencrypted", action="store_true", help="Write a legacy plaintext-hex key (deprecated)"
    )
    keygen.add_argument(
        "--agent", metavar="NAME", help="An agent signing key, kept in the user config dir"
    )
    add_document_json(keygen, "the key's paths and public half (tine-cli-keygen-1)")


__all__ = ["HMAC_KEY_BYTES", "add_keygen_parser", "cmd_keygen"]
