"""``tine serve token mint|list|revoke``: scoped API tokens, offline on ``--root``.

The server need not be running: tokens live in ``<root>/auth.sqlite3``
(``_token_store``) and a running server reads them on every request, so a
revocation applies at once. ``mint`` prints the secret exactly once; only its
digest is stored. ``--json`` prints one ``tine-cli-serve-token-1`` document.
"""

from __future__ import annotations

import argparse
from typing import Any

SCHEMA = "tine-cli-serve-token/1"


def add_token_parser(actions: Any) -> argparse.ArgumentParser:
    token = actions.add_parser("token", help="Mint, list or revoke scoped API tokens (0.52)")
    verbs = token.add_subparsers(dest="token_action", metavar="VERB", required=True)
    mint = verbs.add_parser("mint", help="Mint a token; its secret is printed once")
    mint.add_argument("--access", choices=("read", "write"), default="read",
                      help="What the token may do (default read)")  # fmt: skip
    mint.add_argument(
        "--ref",
        dest="refs",
        action="append",
        metavar="NAMESPACE",
        help="A ref (heads/main) or prefix (heads/ci/) it may reach; repeatable; '*' = all",
    )
    mint.add_argument("--ttl", default="90d", help="Lifetime: 900s, 12h, 30d (max 366d)")
    mint.add_argument("--label", default="", help="A note shown by list")
    mint.add_argument(
        "--role",
        choices=("ingest", "verdict", "approve", "feedback"),
        default=None,
        help="0.90: narrow the token to one role (implies write access)",
    )
    mint.add_argument(
        "--registered",
        action="store_true",
        help="Mint for a tenant somebody has registered: its admins share its data",
    )
    mint.add_argument("--agent", default=None, help="The agent id a role token acts as")
    listing = verbs.add_parser("list", help="The tenant's tokens (never their secrets)")
    revoke = verbs.add_parser("revoke", help="Revoke a token by id (idempotent)")
    revoke.add_argument("token_id", metavar="ID", help="The token's id (`tine serve token list`)")
    for parser in (mint, listing, revoke):
        parser.add_argument("--root", default=argparse.SUPPRESS, help="Remote state directory")
        parser.add_argument("--tenant", default=argparse.SUPPRESS, help="Tenant namespace")
        parser.add_argument("--json", action="store_true", help="Print tine-cli-serve-token-1")
    return token


def _admins(row: dict[str, Any]) -> str:
    return ", ".join(who for who, role in sorted(row["members"].items()) if role == "admin")


def cmd_token(args: argparse.Namespace, console: Any) -> None:
    from opentine.commands.json import emit
    from opentine.remote._admin_store import AdminStore
    from opentine.remote._token_store import TokenStore, parse_ttl

    verb = args.token_action
    store = TokenStore.at(args.root)
    secret = None
    try:
        if verb == "mint":
            ttl = parse_ttl(args.ttl)
            row = AdminStore(args.root).tenant(args.tenant)
            if row and not args.registered:
                raise ValueError(f"tenant {args.tenant} is registered; its admins: {_admins(row)}. "
                                 "They see what the token's holder stores there: pass "
                                 "--registered if that is meant, or pick another name")  # fmt: skip
            access = "write" if args.role else args.access
            secret, record = store.mint(
                args.tenant,
                access,
                args.refs or ["*"],
                ttl=ttl,
                label=args.label,
                role=args.role,
                agent=args.agent or "",
            )
            tokens = [record]
        elif verb == "list":
            tokens = store.list(args.tenant)
        else:
            tokens = [store.revoke(args.token_id, args.tenant)]
    except KeyError:
        raise SystemExit(f"no token {args.token_id} in tenant {args.tenant}") from None
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    if args.json:
        body = {"command": f"serve token {verb}", "schema": SCHEMA, "ok": True, "tokens": tokens}
        emit({**body, **({"token": secret} if secret else {})})
        return
    for item in tokens:
        refs = ",".join(item["refs"])
        role = f"role={item['role']} " if item.get("role") else ""
        console.print(
            f"{item['id']}  {item['state']:8} {item['access']:5} {role}{refs}  "
            f"expires {item['expires_at']}",
            markup=False,
            highlight=False,
        )
    if secret:
        if row:  # the token's holder shares the tenant with these people
            console.print(f"tenant {args.tenant} is registered; its admins: {_admins(row)}",
                          markup=False, highlight=False)  # fmt: skip
        console.print(f"token (shown once): {secret}", markup=False, highlight=False)


__all__ = ["SCHEMA", "add_token_parser", "cmd_token"]
