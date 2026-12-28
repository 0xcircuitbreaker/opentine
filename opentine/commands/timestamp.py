"""``tine trust timestamp data RUN`` and ``tine trust timestamp attach RUN TOKEN.tsr`` (0.31.0).

``data`` writes the exact bytes an RFC 3161 token for RUN must cover (the run's
digest string, no newline) so a query can be built offline::

    tine trust timestamp data run.tine > bound.txt
    openssl ts -query -data bound.txt -sha256 -cert -out q.tsq

Sending ``q.tsq`` to a TSA is the user's job; opentine never contacts one.
``attach`` checks that the response parses and that its messageImprint covers
the run's current digest, then stores it beside the run
(``_timestamp_sidecar``). It does not judge trust: ``tine verify RUN --offline
--tsa-roots FILE.pem`` does.

0.39 (X20): ``data --signature [N]`` prints ``sig:sha256:<hex>`` of the run's
N-th signature block (default the first) instead, so the token covers that
signature and ``tine verify`` reports the verified signing time. ``attach``
accepts a token over the digest or over any signature the run carries.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Any, NoReturn

from opentine.commands.common import _find_run, _terminal, console
from opentine.commands.errors import fail, run_not_found
from opentine.commands.json import emit
from opentine.commands.json_agent import add_document_json, add_json, wants_json

MAX_TOKEN = 256 * 1024


def add_timestamp_parser(sub: Any) -> None:
    stamp = sub.add_parser("timestamp", help="Attach an RFC 3161 timestamp token to a run")
    actions = stamp.add_subparsers(dest="timestamp_command", required=True)
    data = actions.add_parser("data", help="Print the bytes a timestamp token must cover")
    data.add_argument("run_id", metavar="RUN", help="The run to timestamp")
    data.add_argument(
        "--signature",
        nargs="?",
        type=int,
        const=0,
        default=None,
        metavar="N",
        help="Bind to the run's N-th signature block (default 0) instead of its digest",
    )
    attach = actions.add_parser("attach", help="Store a TSA response beside the run")
    attach.add_argument("run_id", metavar="RUN", help="The run the token covers")
    attach.add_argument("token", metavar="TOKEN.tsr", help="DER TimeStampResp or token")
    add_document_json(data, "the bound string (tine-cli-timestamp-1)")
    add_json(attach, "where the token was stored (tine-cli-timestamp-1)")


def _fail(message: str) -> NoReturn:
    fail(message)


def _bound(run_id: str) -> tuple[Path, str]:
    from opentine._timestamp_sidecar import bound_string
    from opentine.core import Run

    path = _find_run(run_id)
    if path is None or not Path(path).is_file():
        run_not_found(run_id)
    result = Run.verify_integrity(path)
    bound = bound_string(result)
    if bound is None:
        _fail(f"{path}: integrity check failed ({result.reason}); refusing to timestamp it")
    return Path(path), bound


def cmd_timestamp(args: argparse.Namespace) -> None:
    from opentine import _timestamp_sidecar as sidecar
    from opentine._tsp import HASHES, parse

    path, bound = _bound(args.run_id)
    sig_bounds = sidecar.signature_bounds(path)
    if args.timestamp_command == "data":
        index = getattr(args, "signature", None)
        if index is not None:
            if not 0 <= index < len(sig_bounds):
                _fail(f"{path} has no signature block {index} ({len(sig_bounds)} stored)")
            bound = sig_bounds[index]
        if wants_json(args):
            emit({"command": "timestamp data", "run": str(path), "bound": bound})
            return
        sys.stdout.write(bound)
        sys.stdout.flush()
        return
    try:
        with open(args.token, "rb") as handle:
            raw = handle.read(MAX_TOKEN + 1)
    except OSError as exc:
        _fail(f"cannot read {args.token}: {exc}")
    if len(raw) > MAX_TOKEN:
        _fail(f"{args.token} exceeds {MAX_TOKEN} bytes")
    try:
        token = parse(raw)
    except ValueError as exc:
        _fail(f"{args.token} is not an RFC 3161 timestamp token: {exc}")
    if token.hash_oid not in HASHES:
        _fail(f"unsupported imprint hash {token.hash_oid}")
    covered = [
        b
        for b in (bound, *sig_bounds)
        if hashlib.new(token.hash_name, b.encode("utf-8")).digest() == token.imprint
    ]
    if not covered:
        _fail(
            f"the token does not cover this run's digest {bound}; see `tine trust timestamp data`"
        )
    bound = covered[0]
    try:
        added = sidecar.attach(path, bound, raw)
    except (OSError, ValueError) as exc:
        _fail(f"cannot store the token: {exc}")
    if wants_json(args):
        emit({"command": "timestamp attach", "run": str(path), "bound": bound, "added": added,
              "path": str(sidecar.sidecar_path(path)),
              "gen_time": token.gen_time.isoformat()})  # fmt: skip
        return
    where = _terminal(str(sidecar.sidecar_path(path)))
    if added:
        console.print(f"[green]attached[/] timestamp {token.gen_time.isoformat()} -> {where}")
    else:
        console.print(f"already attached -> {where}")


COMMANDS = {"timestamp": cmd_timestamp}

__all__ = ["COMMANDS", "add_timestamp_parser", "cmd_timestamp"]
