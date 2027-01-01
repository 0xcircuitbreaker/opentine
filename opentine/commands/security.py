"""Integrity verification, signing, and key generation commands."""

from __future__ import annotations

import argparse
from pathlib import Path

from opentine._artifact_held import held_bytes
from opentine._assurance_cli import assurance_for, cmd_compare_capture, enforce_floor
from opentine._key_hygiene import ed25519_private, hmac_key, hmac_signing_key
from opentine._key_lifecycle_verify import enforce, refused, settle, windows
from opentine._repo_cli_keys import verification_armed
from opentine._signing_pins import normalize_pins
from opentine._trust_policy import apply as apply_trust_policy
from opentine.commands.common import BRAND, _find_run, _hex12, _terminal, console
from opentine.commands.errors import USAGE, VERIFICATION_FAILED, fail, note, run_not_found
from opentine.commands.flags import KEY_MATERIAL_FLAGS, refuse_conflict, refuse_unhonoured
from opentine.commands.intoto import cmd_verify_attestation
from opentine.commands.keygen import cmd_keygen
from opentine.commands.verify_offline import cmd_verify_offline, refuse_without_offline
from opentine.commands.verify_report import (
    emit_verify,
    read_once,
    unchecked_signature,
)
from opentine.core import Run, short_id
from opentine.signing import SignatureError, ed25519_public_from_file


def cmd_verify(args: argparse.Namespace) -> None:
    apply_trust_policy(args)  # before every refusal: policy fields are not typed flags
    refuse_conflict(
        args, ("key_env", "key_file"), hint="Both name an HMAC key; pass the one you mean."
    )
    refuse_conflict(
        args,
        KEY_MATERIAL_FLAGS,
        hint="One signature is checked against one key, and the artifact would pick which.",
    )
    if getattr(args, "compare_capture", None):
        return cmd_compare_capture(args)
    if getattr(args, "offline", False):
        return cmd_verify_offline(args)
    refuse_without_offline(args)
    if getattr(args, "attestation", None):
        from opentine._keyless_root import refuse_root_conflicts

        refuse_root_conflicts(args)
        return cmd_verify_attestation(args)
    from opentine.commands.sigstore import VERIFY_DESTS

    refuse_unhonoured(
        args,
        VERIFY_DESTS,
        mode="without --attestation",
        hint="They check an in-toto attestation's receipt or certificate.",
    )
    path = _find_run(args.run_id)
    as_json = getattr(args, "json", False)
    if not path:
        result = Run.verify_integrity(args.run_id)
        if as_json:
            emit_verify(args.run_id, result, None, policy=getattr(args, "policy_used", None))
            raise SystemExit(1)
        fail(f"FAILED {args.run_id}: {result.reason}")
    with held_bytes(path):  # integrity, signature and assurance judge the same bytes
        _verify_file(args, path, as_json)


def _verify_file(args: argparse.Namespace, path: Path, as_json: bool) -> None:
    result = Run.verify_integrity(path)
    if as_json:
        # One object covering both checks, so a script never has to parse prose.
        # Ordered exactly like the human path below: integrity is the gate, so a
        # failed digest is reported without any authenticity claim beside it.
        armed = result.ok and signature_requested(args)
        signature = signature_result(args, path)[0] if armed else None
        windowed = signature is not None and refused(signature.lifecycle) is not None
        signature = enforce(signature) if signature is not None else None
        unchecked = unchecked_signature(path) if result.ok and not armed else None
        policy = getattr(args, "policy_used", None)
        tier = assurance_for(args, path) if result.ok else None
        emit_verify(path, result, signature, unchecked=unchecked, policy=policy, assurance=tier)
        if not result.ok or (signature is not None and not signature.ok):
            raise SystemExit(VERIFICATION_FAILED if windowed else 1)
        return enforce_floor(args, tier)
    if not result.ok:
        note(f"[red]FAILED[/] {_terminal(path)}: {_terminal(result.reason)}")
        if result.expected:
            note(f"[dim]expected:[/] {_terminal(result.expected)}")
        if result.actual:
            note(f"[dim]actual:[/] {_terminal(result.actual)}")
        raise SystemExit(1)
    digest = result.actual or result.expected or ""
    draft = " [yellow](draft / autosave checkpoint)[/]" if result.draft else ""
    console.print(f"[green]OK[/] {_terminal(path)} sha256:{_hex12(digest)}{draft}")
    if not signature_requested(args) and (unchecked := unchecked_signature(path)) is not None:
        # An OK beside a signed artifact read as "authentic" though nothing was checked.
        console.print(
            f"[yellow]signature present but NOT checked[/] alg={_terminal(unchecked.algorithm)} "
            f"signer={_terminal(unchecked.signer or '-')}: pass --pubkey, --key-file, "
            "--key-env or --pin to check it"
        )
    _verify_signature_if_requested(args, path)
    enforce_floor(args, assurance_for(args, path, show=True))


#: Whether any flag arms the authenticity check; one definition with ``tine verify``'s
#: repository path (_repo_cli_keys.verification_armed), so they cannot disagree.
signature_requested = verification_armed


def signature_result(
    args: argparse.Namespace,
    path: Path,
    source: object = None,
    times: dict[str, str] | None = None,
):
    """Run the armed check: ``(verdict, key fingerprint)``; exit 1 on unreadable keys.

    The fingerprint is the verdict's own: the key of the block it rests on, which the
    pins were checked against. The verdict also carries that key's window at the
    block's verified signing time (*times*); ``enforce`` turns a refusal into a failure.

    ``--pin`` alone means "trust the embedded key if it is one of these"; it never
    combines with an HMAC key, which has no fingerprint to pin.
    """
    key_env = getattr(args, "key_env", None)
    key_file = getattr(args, "key_file", None)
    public_path = getattr(args, "pubkey", None)
    if getattr(args, "pin", None) and (key_env or key_file):
        flag = "--key-env" if key_env else "--key-file"
        fail(f"--pin and {flag} cannot be combined: a pin names an Ed25519 key.", USAGE)
    try:
        pins = normalize_pins(getattr(args, "pin", None))
        secret = hmac_key(key_env, key_file) if key_env or key_file else None
        public = ed25519_public_from_file(public_path) if public_path else None
    # OSError as well as SignatureError: a --key-file/--pubkey path that is missing,
    # a directory, or unreadable came out as an interpreter traceback, which is the
    # single most likely way to mistype one of these options.
    except (OSError, SignatureError) as exc:
        fail(f"SIGNATURE FAILED cannot read the key: {exc}", cause=exc)
    trust_embedded = getattr(args, "trust_embedded_key", False) or bool(pins and not public)
    source = read_once(path) if source is None else source
    result = Run.verify_signature(
        source, hmac_key=secret, public_key=public, trust_embedded=trust_embedded, pins=pins
    )
    result = settle(result, windows(args), times)
    return result, result.key_fingerprint


def _verify_signature_if_requested(args: argparse.Namespace, path: Path) -> None:
    if not signature_requested(args):
        return
    signature, fingerprint = signature_result(args, path)
    if not signature.ok:
        fail(f"SIGNATURE FAILED state={signature.state}: {signature.reason}")
    if why := refused(signature.lifecycle):
        fail(f"KEY LIFECYCLE FAILED {why}", VERIFICATION_FAILED)
    window = "key window checked against an unverified time (use --offline with a timestamp)"
    tofu = (
        " [yellow](TOFU — self-asserted key, not verified)[/]" if "tofu" in signature.state else ""
    )
    key = f" key={_terminal(fingerprint)}" if fingerprint else ""
    console.print(
        f"[green]SIGNATURE OK[/] alg={_terminal(signature.algorithm)} "
        f"key_id={_terminal(signature.key_id or '-')} "
        f"signer={_terminal(signature.signer or '-')}{key}{tofu}"
        + (f" [yellow]({window})[/]" if signature.lifecycle else "")
    )


def _refuse_ignored_sign_flags(args: argparse.Namespace) -> None:
    """Refuse key and destination flags the chosen signing mode cannot honour."""
    if not args.save:
        # Signing in place rewrites args.run_id itself, so there is no separate
        # destination to guard: --overwrite would be accepted and never consulted.
        refuse_unhonoured(
            args,
            ("overwrite",),
            mode="without --save",
            hint="Signing in place always rewrites the source artifact.",
        )
    if args.algorithm == "ed25519":
        refuse_unhonoured(
            args,
            ("key_env", "key_file"),
            mode="with --algorithm ed25519",
            hint="Ed25519 signing reads only --ed25519-key-file.",
        )
        return
    refuse_unhonoured(
        args,
        ("ed25519_key_file",),
        mode=f"with --algorithm {args.algorithm}",
        hint="Pass --algorithm ed25519 to sign with that key.",
    )
    refuse_conflict(
        args, ("key_env", "key_file"), hint="Both name an HMAC key; pass the one you mean."
    )


def cmd_sign(args: argparse.Namespace) -> None:
    _refuse_ignored_sign_flags(args)
    path = _find_run(args.run_id)
    if not path:
        run_not_found(args.run_id)
    integrity = Run.verify_integrity(path)
    if not integrity.ok and not args.force:
        fail(f"Refusing to sign: {integrity.reason}. Pass --force.")
    try:
        if args.algorithm == "ed25519":
            if not args.ed25519_key_file:
                raise SignatureError("--ed25519-key-file is required for ed25519")
            key = ed25519_private(args.ed25519_key_file)
        elif args.key_env or args.key_file:
            key = hmac_signing_key(args.key_env, args.key_file, "--algorithm ed25519 ")
        else:
            raise SignatureError("provide --key-env or --key-file for HMAC signing")
        run = Run.load(path)
        output = Path(args.save) if args.save else path
        # Guarded by --overwrite, never --force: --force waives the integrity
        # refusal above, so reusing it here would let "yes, replace that file"
        # silently also mean "yes, sign this tampered artifact".
        if args.save and output.exists() and not args.overwrite:
            raise SignatureError(f"{output} already exists; pass --overwrite to replace it")
        run.save(
            output,
            sign_key=key,
            sign_algorithm=args.algorithm,
            key_id=args.key_id,
            signer=args.signer,
        )
    # OSError/ValueError/RecursionError too: an unreadable key file, and an artifact
    # --force waved past the integrity refusal, both reach here, and both used to end
    # in a traceback.  `tine migrate` already reports the same failures as messages.
    except (OSError, RecursionError, SignatureError, ValueError) as exc:
        fail(f"Signing failed: {exc}", cause=exc)
    console.print(
        f"[{BRAND}]# Signed[/] {_terminal(short_id(run.id))} "
        f"alg={_terminal(args.algorithm)} key_id={_terminal(args.key_id or '-')}"
    )


__all__ = ["cmd_keygen", "cmd_sign", "cmd_verify", "signature_requested", "signature_result"]
