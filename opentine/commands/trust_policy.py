"""``tine trust policy set|list|show|rm|default``: manage named trust policies.

The store and its safety rules are in :mod:`opentine._trust_policy`; this module
is the CLI. ``policy`` is a real subcommand of the ``trust`` group (not an argv
rewrite to an older verb), wired by ``_cli_groups.add_group_parsers``.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import NoReturn

from opentine._trust_policy import FIELDS, PolicyError, check_name, check_policy, load, save
from opentine.commands.common import _terminal, console
from opentine.commands.errors import fail
from opentine.commands.json_agent import add_json, wants_json

__all__ = ["add_policy_parser", "cmd_trust_policy"]


def add_policy_parser(group_sub: argparse._SubParsersAction) -> None:
    text = ("Named signature trust policies for `tine verify --policy NAME` "
            "(`tine policy` is the admission policy file)")  # fmt: skip
    policy = group_sub.add_parser("policy", help=text, description=text)
    policy.set_defaults(group_handler=cmd_trust_policy)
    sub = policy.add_subparsers(dest="policy_command", metavar="SUBCOMMAND")
    put = sub.add_parser("set", help="Define (replace) a policy")
    put.add_argument("name", help="The policy's name")
    put.add_argument("--pubkey", metavar="FILE", help="Trusted Ed25519 public key")
    put.add_argument("--pin", action="append", metavar="SHA256", help="Pinned key fingerprint")
    put.add_argument("--rekor-key", metavar="FILE", help="Rekor log key (PEM)")
    put.add_argument("--require-receipt", action="store_true", help="Demand a Rekor receipt")
    put.add_argument("--cert-identity", metavar="SAN", help="Keyless: expected signer identity")
    put.add_argument("--cert-oidc-issuer", metavar="URL", help="Keyless: expected OIDC issuer")
    put.add_argument("--fulcio-root", metavar="FILE", help="Keyless: Fulcio root/intermediates")
    put.add_argument("--ct-key", action="append", metavar="FILE", help="Keyless: CT log key(s)")
    put.add_argument("--require-sct", action="store_true", help="Keyless: demand an SCT")
    put.add_argument("--trusted-root", metavar="FILE", help="Keyless: Sigstore trusted_root.json")
    for verb, help_text in (("list", "List policies"), ("show", "Show one policy")):
        child = sub.add_parser(verb, help=help_text)
        if verb == "show":
            child.add_argument("name", help="The policy to show")
        child.add_argument("--json", action="store_true", help="Emit a JSON object instead")
    drop = sub.add_parser("rm", help="Delete a policy")
    drop.add_argument("name", help="The policy to delete")
    default = sub.add_parser("default", help="Show, set or --clear the default policy")
    default.add_argument("name", nargs="?", help="The policy to use by default (omit to show it)")
    default.add_argument("--clear", action="store_true", help="Apply no policy by default")
    for child in (put, drop, default):
        add_json(child, "the policy change (tine-cli-trust-policy-1)")


def _fail(message: str) -> NoReturn:
    fail(message, prefix="trust policy: ")


def _absolute_file(path: str, flag: str, reader) -> str:
    from opentine._signing_keys import SignatureError

    target = Path(path).expanduser().resolve()
    try:
        reader(target)
    except (OSError, ValueError, SignatureError) as exc:
        _fail(f"{flag} {path}: {exc}")
    return str(target)


_KEYLESS = ("cert_identity", "cert_oidc_issuer", "fulcio_root")


def _policy_from(args: argparse.Namespace) -> dict:
    from opentine._fulcio_verify import load_roots
    from opentine._rekor_proof import load_log_key
    from opentine._signing_keys import ed25519_public_from_file

    def pem(load):
        return lambda path: load(path.read_bytes()[: 1 << 20])

    policy: dict = {}
    if args.pubkey:
        policy["pubkey"] = _absolute_file(args.pubkey, "--pubkey", ed25519_public_from_file)
    if args.pin:
        from opentine._signing_pins import normalize_pins

        policy["pin"] = sorted(normalize_pins(args.pin))
    if args.rekor_key:
        policy["rekor_key"] = _absolute_file(args.rekor_key, "--rekor-key", pem(load_log_key))
    if args.require_receipt:
        policy["require_receipt"] = True
    for field in ("cert_identity", "cert_oidc_issuer"):
        if getattr(args, field):
            policy[field] = getattr(args, field)
    if args.fulcio_root:
        policy["fulcio_root"] = _absolute_file(args.fulcio_root, "--fulcio-root", pem(load_roots))
    if args.trusted_root:
        from opentine._trusted_root import parse_trusted_root

        reader = pem(parse_trusted_root)
        policy["trusted_root"] = _absolute_file(args.trusted_root, "--trusted-root", reader)
    keyless = [f for f in (*_KEYLESS, "trusted_root") if f in policy]
    rooted = "trusted_root" in policy or {"fulcio_root", "rekor_key"} <= set(policy)
    if keyless and not ({"cert_identity", "cert_oidc_issuer"} <= set(policy) and rooted):
        _fail("a keyless policy needs --cert-identity, --cert-oidc-issuer and --fulcio-root "
              "with --rekor-key, or --trusted-root")  # fmt: skip
    if (
        "trusted_root" in policy
        and {"rekor_key", "fulcio_root"} & set(policy)
        or (args.ct_key and "trusted_root" in policy)
    ):
        _fail("--trusted-root replaces --rekor-key, --fulcio-root and --ct-key")
    if args.ct_key:
        from opentine._fulcio_sct import load_ct_keys

        policy["ct_key"] = [_absolute_file(p, "--ct-key", pem(load_ct_keys)) for p in args.ct_key]
    if args.require_sct:
        policy["require_sct"] = True
    sct_root = {"ct_key", "trusted_root"} & set(policy)
    if ("require_sct" in policy and not sct_root) or ("ct_key" in policy and not keyless):
        _fail("--ct-key belongs to a keyless policy, and --require-sct needs --ct-key")
    if not ({"pubkey", "pin"} & set(policy) or keyless):
        _fail("a policy needs a trust root: --pubkey, --pin, or the keyless flags")
    return policy


def _emit(payload: dict) -> None:
    from opentine.commands.json import emit

    emit({"command": "trust policy", **payload})


def cmd_trust_policy(args: argparse.Namespace) -> None:
    verb = getattr(args, "policy_command", None)
    if verb is None:
        from opentine.commands.groups import cmd_group

        return cmd_group(args)
    try:
        table = load()
        name = check_name(args.name) if getattr(args, "name", None) else None
        if verb == "set":
            table["policies"][name] = check_policy(name, _policy_from(args))
            save(table)
            if wants_json(args):
                return _emit({"action": "set", "name": name, "policy": table["policies"][name],
                              "default": table["default"] == name})  # fmt: skip
            console.print(f"policy {_terminal(name)} saved", highlight=False)
        elif verb == "list":
            _list(args, table)
        elif verb == "show":
            if name not in table["policies"]:
                _fail(f"unknown policy {name!r}")
            policy = table["policies"][name]
            if args.json:
                _emit({"name": name, "default": table["default"] == name, "policy": policy})
                return
            for field in FIELDS:
                if field in policy:
                    console.print(f"{field}={_terminal(policy[field])}", highlight=False)
        elif verb == "rm":
            if table["policies"].pop(name, None) is None:
                _fail(f"unknown policy {name!r}")
            table["default"] = None if table["default"] == name else table["default"]
            save(table)
            if wants_json(args):
                return _emit({"action": "rm", "name": name, "default": table["default"]})
            console.print(f"policy {_terminal(name)} removed", highlight=False)
        else:
            _default(args, table, name)
    except (OSError, PolicyError) as exc:
        _fail(str(exc))


def _list(args: argparse.Namespace, table: dict) -> None:
    if args.json:
        _emit({"default": table["default"], "policies": table["policies"]})
        return
    for name in sorted(table["policies"]):
        mark = " (default)" if name == table["default"] else ""
        console.print(f"{_terminal(name)}{mark}", highlight=False)


def _default(args: argparse.Namespace, table: dict, name: str | None) -> None:
    if args.clear and name:
        _fail("give a policy name or --clear, not both")
    if not args.clear and not name:
        if wants_json(args):
            _emit({"action": "default", "default": table["default"]})
        elif table["default"]:
            console.print(_terminal(table["default"]), highlight=False)
        return
    if name and name not in table["policies"]:
        _fail(f"unknown policy {name!r}")
    table["default"] = name
    save(table)
    if wants_json(args):
        return _emit({"action": "default", "default": name})
    console.print(f"default policy: {_terminal(name or '(none)')}", highlight=False)
