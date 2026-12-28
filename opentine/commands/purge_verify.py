"""``tine repo storage purge verify [OID]``: check tombstones received from elsewhere.

A bundle, a fetch or a pack brings tombstones its sender chose. They are stored
marked unverified (:mod:`opentine.repository._tombstones`), because a tombstone
turns a missing blob into a purged one. This checks each marked record, or the
one OID names, under ``--key-file`` or ``--pubkey`` and removes the mark of
those that verify. A key embedded in the record proves nothing about its
sender, so without a key of the caller's the record stays unverified. It exits
4 while any record it checked is not verified; signers with different keys are
checked by one run per key.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any

from opentine.commands.common import console
from opentine.commands.errors import NOT_FOUND, VERIFICATION_FAILED, fail
from opentine.commands.json import emit
from opentine.commands.purge import check_keys, row_for


def cmd_purge_verify(args: argparse.Namespace) -> None:
    from opentine.repository import Repo, _tombstones

    if args.list or args.reason or args.actor or args.key_id or args.ed25519_key_file:
        raise ValueError("purge verify takes only an OID, --key-file or --pubkey, and --json")
    repo = Repo.open(args.repo)
    hmac, public = check_keys(args)
    if args.only and args.only not in _tombstones.listed(repo):
        fail(f"no tombstone of {args.only}", NOT_FOUND)
    wanted = [args.only] if args.only else _tombstones.unverified(repo)
    rows = [row_for(repo, oid, hmac, public) for oid in wanted]
    verified = [row["oid"] for row in rows if row["state"] == "verified"]
    for oid in verified:
        _tombstones.accept(repo, oid)
    ok = len(verified) == len(rows)
    if args.json:
        emit({"command": "purge-verify", "ok": ok, "tombstones": rows, "verified": verified,
              "unverified": _tombstones.unverified(repo)})  # fmt: skip
    else:
        for row in rows:
            color = "green" if row["state"] == "verified" else "red"
            why = f"  {row['reason']}" if row["reason"] else ""
            console.print(f"{row['oid']}  [{color}]{row['state']}[/]  {row['actor'] or '-'}{why}")
        console.print(f"{len(verified)} of {len(rows)} received tombstone(s) verified")
        if not ok and hmac is None and public is None:
            console.print("Name the key you trust: --pubkey PATH or --key-file PATH")
    if not ok:
        raise SystemExit(VERIFICATION_FAILED)


def fsck_notes(result: Any) -> None:
    """What ``tine fsck`` says on stderr beside its JSON; neither is a failure."""
    if not getattr(result, "complete", True):  # a clean stop: say how far it got
        done = f"{result.checked} of {result.objects}"
        print(f"fsck: budget reached after {done} objects", file=sys.stderr)
    if pending := len(getattr(result, "tombstones_unverified", ())):
        check = "tine repo storage purge verify --pubkey KEY"
        print(f"fsck: {pending} received tombstone(s) unverified (`{check}`)", file=sys.stderr)


__all__ = ["cmd_purge_verify", "fsck_notes"]
