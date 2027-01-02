"""``tine serve ACTION``: the operator's offline maintenance verbs (see ``_admin``).

Without an action ``tine serve`` runs the server, exactly as before. With one, it
opens the same ``--root`` storage (decrypting with ``TINE_KMS_KEY``, as the
server does) and exits; no network listener is involved.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from typing import Any

from opentine.commands.json_agent import add_json, wants_json

ACTIONS = ("refs", "delete-ref", "associations", "delete-objects", "purge", "reseal",
           "check-vsas", "token")  # fmt: skip


def _scoped(parser: argparse.ArgumentParser) -> None:
    # SUPPRESS keeps `tine serve --root R purge` working: an option given before
    # the action is not overwritten by the action parser's default.
    parser.add_argument("--root", default=argparse.SUPPRESS, help="Remote state directory")
    parser.add_argument("--tenant", default=argparse.SUPPRESS, help="Tenant namespace")


def add_admin_parsers(serve: argparse.ArgumentParser) -> None:
    actions = serve.add_subparsers(
        dest="admin_action",
        metavar="ACTION",
        help="Offline maintenance on --root instead of serving (no network listener)",
    )
    refs = actions.add_parser("refs", help="List the tenant's refs straight from storage")
    delete_ref = actions.add_parser("delete-ref", help="Delete a ref (compare-and-swap)")
    delete_ref.add_argument("name", help="The ref to delete")
    delete_ref.add_argument("--expect", metavar="OID", help="Delete only if the ref targets OID")
    associations = actions.add_parser(
        "associations", help="List annotations/attestations naming an object, oldest first"
    )
    associations.add_argument("target", metavar="OID", help="The object whose associations to list")
    delete_objects = actions.add_parser(
        "delete-objects", help="Delete objects that no ref reaches except as associations"
    )
    delete_objects.add_argument("oids", nargs="*", metavar="OID", help="Object oids to delete")
    delete_objects.add_argument("--from", dest="from_file", metavar="FILE", help="'-' for stdin")
    purge = actions.add_parser("purge", help="Delete objects no ref reaches")
    purge.add_argument(
        "--grace-seconds",
        type=float,
        default=3600.0,
        help="Keep unreferenced objects written this recently (default 3600)",
    )
    purge.add_argument(
        "--force",
        action="store_true",
        help="Allow --grace-seconds below 60, which can race a push in progress",
    )
    reseal = actions.add_parser(
        "reseal", help="Rewrite stored objects as aes3 (0.11 rollback), aes4 (compressed) or aes6"
    )
    reseal.add_argument("--to", required=True, choices=("aes3", "aes4", "aes6"),
                        help="The sealed form to write")  # fmt: skip
    reseal.add_argument(
        "--from",
        dest="source",
        choices=("aes2",),
        help="Only rewrite tenant-bound TINEAES1/TINEAES2 objects into the slot-bound form",
    )
    for parser in (delete_objects, purge, reseal):
        parser.add_argument("--dry-run", action="store_true", help="Report without changing")
    for parser in (refs, delete_ref, associations, delete_objects, purge, reseal):
        _scoped(parser)
        add_json(parser, "the result with its command name (tine-cli-serve-admin-1)")
    from opentine.remote._token_cli import add_token_parser
    from opentine.remote._vsa_check_cli import add_check_parser

    add_check_parser(actions)
    add_token_parser(actions)  # 0.52: scoped API tokens


#: Below this, ``purge`` needs ``--force``: a concurrent push may lose objects.
MIN_SAFE_GRACE = 60.0


def _oids(args: argparse.Namespace) -> list[str]:
    oids = list(args.oids)
    if args.from_file:
        handle = sys.stdin if args.from_file == "-" else open(args.from_file, encoding="utf-8")
        with handle:
            oids.extend(line.strip() for line in handle if line.strip())
    return oids


def cmd_serve_admin(args: argparse.Namespace, console: Any) -> None:
    from opentine.remote._admin import RemoteAdmin

    action = args.admin_action
    if action == "token":  # 0.52: no KMS key needed (_token_cli)
        from opentine.remote._token_cli import cmd_token

        return cmd_token(args, console)
    if action == "check-vsas":  # read-only: RemoteAdmin would open the log for writing
        from opentine.remote._vsa_check_cli import cmd_check_vsas

        return cmd_check_vsas(args, console)
    # An install reuses old orphaned objects; with no grace a purge can remove
    # them between that install and its ref update (the fence cannot help).
    if action == "purge" and args.grace_seconds < MIN_SAFE_GRACE:
        if not (args.force or args.dry_run):
            raise SystemExit(
                f"--grace-seconds below {MIN_SAFE_GRACE:g} can delete objects a push in "
                "progress is about to reference; pass --force if no client is writing"
            )
    admin = RemoteAdmin.open(args.root)
    if action == "refs":
        result: Any = {"refs": admin.refs(args.tenant)}
    elif action == "delete-ref":
        deleted = admin.delete_ref(args.tenant, args.name, args.expect)
        result = {"deleted": deleted, "name": args.name}
    elif action == "associations":
        result = {"associations": admin.associations(args.tenant, args.target)}
    elif action == "delete-objects":
        result = asdict(admin.delete_objects(args.tenant, _oids(args), dry_run=args.dry_run))
    elif action == "reseal":
        from opentine.remote._admin_reseal import reseal

        resealed = reseal(
            admin.objects, args.tenant, args.to, dry_run=args.dry_run, source=args.source
        )
        result = asdict(resealed)
    else:
        purge = admin.purge(args.tenant, grace_seconds=args.grace_seconds, dry_run=args.dry_run)
        result = asdict(purge)
    if wants_json(args):
        result = {"command": f"serve {action}", "tenant": args.tenant, **result}
    print(json.dumps(result, indent=2, sort_keys=True))
    if action == "delete-ref" and not result["deleted"]:
        raise SystemExit(1)
