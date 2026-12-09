"""``tine export oms sign|verify`` (0.95): OpenSSF Model Signing exports.

``tine export oms sign MODEL --key PEM`` writes an OMS bundle (:mod:`opentine._oms_sign`)
signed with an ECDSA P-256 key; ``tine verify --model-signature BUNDLE --model MODEL
--model-pubkey PUB`` checks it with the public key.

``tine export oms verify BUNDLE --model MODEL`` checks a certificate (keyless) OMS
bundle offline (:mod:`opentine._oms_cert`) under supplied trust roots and a pinned
identity policy. It is an export-side command: it never feeds ``tine verify``,
which keeps refusing certificate bundles (SPEC 4.26). Its ``oms-cert.*`` codes
belong to this command only. Exit 0 only when verified, 1 when a check fails,
2 for a usage error. ``tine oms ...`` is the same command.
"""

from __future__ import annotations

import argparse
import hashlib
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from opentine._canon_json import compact_sorted_ascii_line
from opentine.commands.common import _terminal, console
from opentine.commands.errors import USAGE, error

SCHEMA = "tine-cli-oms/1"


def rewrite(argv: list[str]) -> list[str]:
    """``tine export oms VERB ...`` -> ``tine oms VERB ...`` (a run file named oms keeps its)."""
    if argv[:2] == ["export", "oms"] and not Path("oms").exists():
        return ["oms", *argv[2:]]
    return argv


def add_oms_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("oms", help="OpenSSF Model Signing: sign, verify certificates")
    verbs = parser.add_subparsers(dest="oms_command", required=True)
    sign = verbs.add_parser("sign", help="Sign a model directory as an OMS bundle")
    sign.add_argument("model", metavar="MODEL", help="The model directory (or one file)")
    sign.add_argument("--key", required=True, metavar="PEM", help="ECDSA P-256 private key")
    sign.add_argument("--out", metavar="FILE", help="Bundle path (default MODEL.oms.json)")
    sign.add_argument("--ignore", action="append", default=[], metavar="PATH",
                      help="Leave this relative path out; recorded in ignore_paths")  # fmt: skip
    sign.add_argument("--name", metavar="NAME", help="Subject name (default: the folder name)")
    sign.add_argument("--force", action="store_true", help="Replace an existing --out")
    sign.add_argument("--json", action="store_true")
    check = verbs.add_parser("verify", help="Verify a certificate OMS bundle offline")
    check.add_argument("bundle", metavar="BUNDLE", help="The OMS bundle (.json)")
    check.add_argument("--model", required=True, metavar="PATH", help="The model it signs")
    check.add_argument("--trusted-root", metavar="FILE", help="Sigstore trusted_root.json")
    check.add_argument("--fulcio-root", metavar="PEM", help="Trusted CA certificates")
    check.add_argument("--rekor-key", metavar="PEM", help="Trusted transparency-log key")
    check.add_argument("--cert-oidc-issuer", required=True, metavar="URL", help="Pinned issuer")
    who = check.add_mutually_exclusive_group(required=True)
    who.add_argument("--cert-identity", metavar="SAN", help="Pinned identity (exact)")
    who.add_argument("--cert-identity-regexp", metavar="RE",
                     help="Pinned identity pattern (must match a whole SAN)")  # fmt: skip
    check.add_argument("--now", metavar="TIME", help="Clock, YYYY-MM-DDTHH:MM:SSZ (default now)")
    check.add_argument("--json", action="store_true")


def _now(text: str | None) -> datetime:
    if not text:
        return datetime.now(UTC)
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise error(f"--now: {exc}", USAGE, prefix="oms verify: ") from exc


def _sign(args: argparse.Namespace) -> dict[str, Any]:
    from opentine import _oms_sign
    from opentine._export_write import write_private
    from opentine._key_store import PassphraseUnavailable
    from opentine._signed_record import RecordError

    model = Path(args.model)
    out = Path(args.out) if args.out else model.with_name(model.name + ".oms.json")
    if out.exists() and not args.force:
        raise error(f"{out.as_posix()} already exists; pass --force", prefix="oms sign: ")
    ignore = list(args.ignore)
    if model.is_dir() and out.resolve().is_relative_to(model.resolve()):
        ignore.append(out.resolve().relative_to(model.resolve()).as_posix())  # named, not hidden
    try:
        ignore = _oms_sign.clean_ignore(ignore)
        key = _oms_sign.private_key(Path(args.key).read_bytes(), "--key")
        bundle, summary = _oms_sign.sign_dir(model, key, ignore=ignore, name=args.name,
                                             skip=(out,))  # fmt: skip
    except RecordError as exc:
        raise error(f"{exc.code}: {exc}", prefix="oms sign: ") from exc
    except (OSError, ValueError, PassphraseUnavailable) as exc:
        raise error(exc, prefix="oms sign: ") from exc
    data = compact_sorted_ascii_line(bundle)
    try:
        write_private(out, data)
    except (OSError, ValueError) as exc:
        raise error(exc, prefix="oms sign: ") from exc
    return {"command": "oms sign", "schema": SCHEMA, "ok": True, "out": out.as_posix(),
            "sha256": hashlib.sha256(data).hexdigest(), **summary}  # fmt: skip


def _verify(args: argparse.Namespace) -> dict[str, Any]:
    from opentine import _oms, _oms_cert
    from opentine._json_shallow import loads
    from opentine._signed_record import RecordError

    now = _now(args.now)
    if bool(args.trusted_root) == bool(args.fulcio_root or args.rekor_key):
        raise error("pass --trusted-root, or both --fulcio-root and --rekor-key", USAGE,
                    prefix="oms verify: ")  # fmt: skip
    if not args.trusted_root and not (args.fulcio_root and args.rekor_key):
        raise error("--fulcio-root and --rekor-key go together", USAGE, prefix="oms verify: ")
    keys: dict[str, Any] = {}
    try:
        if args.trusted_root:
            from opentine._trusted_root import load_trusted_root

            keys["trusted_root"] = load_trusted_root(args.trusted_root)
        else:
            from opentine._fulcio_verify import load_roots
            from opentine._rekor_proof import load_log_key

            keys["roots"] = load_roots(Path(args.fulcio_root).read_bytes())
            keys["log_key"] = load_log_key(Path(args.rekor_key).read_bytes())
        raw = Path(args.bundle).read_bytes()
        if len(raw) > 4 << 20:
            raise ValueError(f"{args.bundle} exceeds {4 << 20} bytes")
        document = loads(raw)
    except (OSError, ValueError) as exc:
        raise error(exc, USAGE, prefix="oms verify: ") from exc
    if args.cert_identity_regexp is not None:
        import re

        try:
            re.compile(args.cert_identity_regexp)
        except re.error as exc:
            raise error(f"--cert-identity-regexp: {exc}", USAGE, prefix="oms verify: ") from exc
    policy = {"issuer": args.cert_oidc_issuer, "identity": args.cert_identity,
              "pattern": args.cert_identity_regexp}  # fmt: skip
    head = {"command": "oms verify", "schema": SCHEMA, "bundle": Path(args.bundle).as_posix()}
    try:
        files = _oms.digest_dir(args.model)  # only signed ignore_paths leave a file out
        row = _oms_cert.verify(document, files, policy=policy, now=now, **keys)
    except _oms_cert.OmsCertFail as exc:
        return {**head, "ok": False, "code": exc.code, "reason": str(exc)}
    except RecordError as exc:  # a file-set refusal from the walk (a symlink, too many files)
        return {**head, "ok": False, "code": _oms_cert.PREFIX + exc.code.removeprefix("oms."),
                "reason": str(exc)}  # fmt: skip
    return {**head, "ok": True, "code": "oms-cert.verified", "reason": "verified", **row}


def cmd_oms(args: argparse.Namespace) -> None:
    row = _sign(args) if args.oms_command == "sign" else _verify(args)
    if args.json:
        from opentine.commands.json import emit

        emit(row)
    elif args.oms_command == "sign":
        console.print(f"Signed {row['files']} files: {_terminal(row['out'])} "
                      f"({row['used_key_fingerprint']})", markup=False)  # fmt: skip
    else:
        console.print(f"{row['code']}: {_terminal(row['reason'])}", markup=False)
    if not row["ok"]:
        raise SystemExit(1)


COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {"oms": cmd_oms}

__all__ = ["COMMANDS", "SCHEMA", "add_oms_parser", "cmd_oms", "rewrite"]
