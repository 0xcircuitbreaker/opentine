"""``tine trust witness feed SNAPSHOT --key-file KEY --name N [--tier recomputed|attested]`` (0.99).

Cosigns a verified-results feed's checkpoint (:mod:`opentine._feed_witness`):
``recomputed`` re-verifies every entry under this witness's own trust list
(``--repo``) before cosigning, ``attested`` checks the log only. Either tier
refuses a rollback or fork against the last checkpoint it cosigned for the
feed (``--state``), with exit 4.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from opentine import _safe_write


def add_witness_feed_parser(actions: Any) -> None:
    feed = actions.add_parser("feed", help="Witness a verified-results feed snapshot (0.99)")
    feed.add_argument("snapshot", metavar="SNAPSHOT", help="tine feed show snapshot file")
    feed.add_argument("--key", required=True, metavar="KEY", help="Ed25519 key file")
    feed.add_argument("--name", required=True, help="Witness name (e.g. example.com/w1)")
    feed.add_argument("--tier", choices=("recomputed", "attested"), default="recomputed",
        help="recomputed (default) re-verifies every entry; attested checks the log")  # fmt: skip
    feed.add_argument("--log-vkey", metavar="VKEY", help="Pin the feed's log key")
    feed.add_argument("--state", help="Witness state directory (default: XDG state dir)")
    feed.add_argument("--repo", default=".", metavar="PATH", help="Repository whose trust counts")
    feed.add_argument("--out", metavar="FILE", help="Write the cosigned checkpoint here")
    feed.add_argument("--json", action="store_true", help="Emit a JSON object instead")


def _store(path: str) -> Path | None:
    from opentine.repo import Repo

    try:
        return Path(Repo.open(path).path)
    except (OSError, ValueError):
        return None  # no repository: nothing is trusted, so recomputed refuses


def cmd_witness_feed(args: argparse.Namespace, state_default: str) -> None:
    from opentine._feed import FeedError
    from opentine._feed_witness import witness_feed
    from opentine._signing_keys import SignatureError, ed25519_private_from_file
    from opentine.commands.common import console
    from opentine.commands.errors import VERIFICATION_FAILED, fail
    from opentine.commands.json import emit

    try:
        key = ed25519_private_from_file(args.key)
        with open(args.snapshot, "rb") as handle:
            raw = handle.read(64 * 1024 * 1024 + 1)
        result = witness_feed(raw, key, args.name, Path(args.state or state_default),
                              store=_store(args.repo), tier=args.tier,
                              log_vkey=args.log_vkey)  # fmt: skip
    except FeedError as exc:
        fail(
            f"{exc.code}: {exc}", VERIFICATION_FAILED, prefix="tine trust witness feed: ", cause=exc
        )
    except (OSError, SignatureError, ValueError) as exc:
        fail(exc, prefix="tine trust witness feed: ", cause=exc)
    if args.out:
        with _safe_write.open_file(args.out, "wb") as handle:
            handle.write(result["checkpoint"].encode("utf-8"))
    if args.json:
        emit(result)
    else:
        console.print(f"cosigned {result['origin']} at size {result['size']} ({args.tier})",
                      markup=False, highlight=False)  # fmt: skip


__all__ = ["add_witness_feed_parser", "cmd_witness_feed"]
