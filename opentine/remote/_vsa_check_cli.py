"""``tine serve check-vsas``: check the admission VSAs on disk against the audit log.

Before 0.99.22 a VSA was written before its ref moved, so a refused or lost push left
one too. The check copies the authenticated log (``_audit_read``), then reads the folder
(``_vsa_records``), so the record of every logged move is there even if the server is
running. It pairs them (``_vsa_match``) and changes nothing. With ``--output`` and
``--key-file`` it also signs the confirmed records again under a new key
(``_vsa_resign``).
"""

from __future__ import annotations

import argparse
import os
from collections import Counter
from typing import Any

from opentine._usage_error import UsageError
from opentine.commands.errors import ERROR, VERIFICATION_FAILED, fail
from opentine.commands.json_agent import add_json, wants_json
from opentine.remote._listen_cli import DefaultTenant
from opentine.remote._vsa_records import (
    CONFIRMED,
    INVALID,
    STATES,
    UNDETERMINED,
    UNSUPPORTED,
    Record,
)
from opentine.remote.backend import valid_tenant

#: Records of one state printed to a person; ``--json`` has them all.
MAX_SHOWN = 20
_COLORS = {INVALID: "red", UNSUPPORTED: "red", UNDETERMINED: "yellow", CONFIRMED: "green"}


def add_check_parser(actions: Any) -> argparse.ArgumentParser:
    parser = actions.add_parser(
        "check-vsas", help="Check the VSAs in --vsa-dir against the audit log; re-sign good ones"
    )
    parser.add_argument("--vsa-dir", metavar="DIR", default=argparse.SUPPRESS,
                        help="The server's --vsa-dir; give the whole folder")  # fmt: skip
    parser.add_argument("--pubkey", action="append", metavar="FILE",
                        help="A public key the server signed with (repeatable)")  # fmt: skip
    parser.add_argument("--vsa-signing-key", metavar="FILE", default=argparse.SUPPRESS,
                        help="Or the server's current signing key itself")  # fmt: skip
    parser.add_argument("-o", "--output", metavar="PATH",
                        help="Write the confirmed records, re-signed, to this new folder; "
                             "needs the old key too")  # fmt: skip
    parser.add_argument("--key-file", metavar="KEY",
                        help="The server's new signing key, for --output")  # fmt: skip
    parser.add_argument("--root", default=argparse.SUPPRESS, help="Remote state directory")
    parser.add_argument("--tenant", default=argparse.SUPPRESS,
                        help="Check only this tenant (default: every tenant)")  # fmt: skip
    add_json(parser, "every record and its state (tine-cli-serve-check-vsas-1)")
    return parser


def _private(path: str, flag: str) -> Any:
    from opentine._signing_keys import SignatureError, ed25519_private_from_file

    try:
        return ed25519_private_from_file(path, signer=False, legacy_warn=False)
    except (OSError, SignatureError) as exc:
        raise SystemExit(f"tine serve: {flag}: {exc}") from exc


def _trusted(args: argparse.Namespace) -> list[bytes]:
    from opentine._signing_keys import SignatureError, ed25519_public_from_file

    keys = []
    for path in args.pubkey or ():
        try:
            keys.append(ed25519_public_from_file(path).public_bytes_raw())
        except (OSError, SignatureError, ValueError) as exc:
            raise SystemExit(f"tine serve: --pubkey: {exc}") from exc
    if args.vsa_signing_key:
        private = _private(args.vsa_signing_key, "--vsa-signing-key")
        keys.append(private.public_key().public_bytes_raw())
    return keys


def _only_tenant(args: argparse.Namespace) -> str | None:
    """The tenant typed; the server's own default means every tenant here."""
    if isinstance(args.tenant, DefaultTenant):
        return None
    try:
        return valid_tenant(args.tenant)
    except ValueError as exc:
        raise UsageError(f"--tenant: {args.tenant!r} cannot name a tenant") from exc


def _row(record: Record) -> dict[str, str]:
    names = ("tenant", "file", "state", "reason", "ref", "oid", "time", "policy")
    return {name: value for name in names if (value := getattr(record, name))}


def _print(records: list[Record], counts: dict[str, int], signed: dict | None, console) -> None:
    from opentine.commands.common import _terminal

    def line(text: str) -> None:
        console.print(text, highlight=False, soft_wrap=True)

    for state in STATES[:-1]:
        rows = [record for record in records if record.state == state]
        for record in rows[:MAX_SHOWN]:
            name = f"{record.tenant}/{record.file}" if record.tenant else record.file
            line(f"[{_COLORS[state]}]{state}[/]  {_terminal(name)}")
            if record.ref:
                line(f"    {_terminal(f'{record.ref} -> {record.oid} at {record.time}')}")
            line(f"    {_terminal(record.reason)}")
        if len(rows) > MAX_SHOWN:
            line(f"  ... and {len(rows) - MAX_SHOWN} more {state}; --json lists all")
    line(f"{len(records)} records: " + ", ".join(f"{counts[s]} {s}" for s in reversed(STATES)))
    if signed:
        line(f"{signed['written']} confirmed records signed again in {_terminal(signed['path'])}")
        line(f"new key for gates to pin: {signed['public_key']} (kid {signed['kid']})")


def cmd_check_vsas(args: argparse.Namespace, console: Any) -> None:
    from opentine.commands.json import emit
    from opentine.remote import _vsa_resign
    from opentine.remote._audit_read import AuditLogBusy, AuditLogError, scan
    from opentine.remote._vsa_match import Evidence
    from opentine.remote._vsa_records import read_records
    from opentine.remote.security import LocalKeyProvider

    if not args.vsa_dir:
        raise UsageError("check-vsas needs --vsa-dir, the folder the server writes VSAs to")
    if bool(args.output) != bool(args.key_file):
        raise UsageError("--output and --key-file go together: a new folder and a new key")
    keys, new, new_key = _trusted(args), None, None
    if args.output:
        if not keys:
            raise UsageError("--output needs the old key: --pubkey or --vsa-signing-key")
        new = _private(args.key_file, "--key-file")
        new_key = _vsa_resign.check_new_key(new, keys)
    tenant = _only_tenant(args)

    def read() -> Evidence:  # once the log is copied
        return Evidence(read_records(args.vsa_dir, keys, tenant=tenant, new_key=new_key))

    if args.output:
        _vsa_resign.check_target(args.vsa_dir, args.output)
    try:
        key = LocalKeyProvider.from_env().derive_audit_key()
        evidence = scan(args.root, key, read)
    except AuditLogError as exc:
        fail(f"{exc}; nothing was checked", VERIFICATION_FAILED)
    except AuditLogBusy as exc:
        fail(f"{exc}; nothing was checked", ERROR)
    records = evidence.found
    if not records:
        whose = f" for tenant {tenant}" if tenant else ""
        raise ValueError(f"no records{whose} in {args.vsa_dir}")
    evidence.decide()
    signed = _vsa_resign.resign(args.vsa_dir, args.output, records, new) if new else None
    found = Counter(record.state for record in records)
    counts = {state: found[state] for state in STATES}
    if wants_json(args):
        document = {"command": "serve check-vsas", "ok": counts[CONFIRMED] == len(records),
                    "path": os.path.abspath(args.vsa_dir), "counts": counts,
                    "records": [_row(record) for record in records]}  # fmt: skip
        emit({**document, **({"signed": signed} if signed else {})})
    else:
        _print(records, counts, signed, console)
    if counts[INVALID] or counts[UNSUPPORTED]:
        raise SystemExit(VERIFICATION_FAILED)
    if counts[UNDETERMINED]:
        raise SystemExit(ERROR)


__all__ = ["add_check_parser", "cmd_check_vsas"]
