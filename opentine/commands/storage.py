"""``tine gc``, ``tine repack``, ``tine archive`` and ``tine compress``."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from opentine.commands.archive import add_archive_parsers, cmd_archive
from opentine.commands.common import BRAND, console
from opentine.commands.du import DU_COMMANDS, _refuse, _repo
from opentine.commands.errors import fail
from opentine.commands.gc_sweep import add_sweep_flags, cmd_sweep
from opentine.commands.hold import HOLD_COMMANDS
from opentine.commands.json import emit
from opentine.commands.json_agent import add_json, wants_json
from opentine.commands.op import OP_COMMANDS
from opentine.commands.retention import RETENTION_COMMANDS
from opentine.commands.storage_packs import add_pack_form_flags, opt_in, opt_out
from opentine.commands.watch import WATCH_COMMANDS

_CODECS = ("zstd", "zlib")


def _size(count: int) -> str:
    value = float(count)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{count} B"


def _level(text: str) -> int:
    value = int(text)
    if not 1 <= value <= 22:
        raise argparse.ArgumentTypeError("level must be 1-22")
    return value


def add_storage_parsers(sub: argparse._SubParsersAction) -> None:
    from opentine.commands.du import add_du_parsers
    from opentine.commands.fanout import add_fanout_parsers
    from opentine.commands.hold import add_hold_parser
    from opentine.commands.op import add_op_parsers
    from opentine.commands.retention import add_retention_parser
    from opentine.commands.watch import add_watch_parser
    from opentine.commands.worktree import add_worktree_parser

    add_du_parsers(sub)
    add_hold_parser(sub)
    add_retention_parser(sub)
    add_op_parsers(sub)
    add_watch_parser(sub)
    add_fanout_parsers(sub)  # after `run`, which it extends with --parallel
    add_worktree_parser(sub)
    for name, text in (
        ("gc", "Pack loose repository objects into compressed packs"),
        ("repack", "Rewrite every object (loose and packed) into one pack"),
    ):
        command = sub.add_parser(name, help=text)
        command.add_argument("--repo", default=".")
        command.add_argument("--codec", choices=_CODECS, help="Pack codec (default: zstd)")
        command.add_argument(
            "--level",
            type=_level,
            help="Compression level: zstd 1-22 (default 19), zlib 1-9 (default 9)",
        )
        command.add_argument(
            "--keep-transfer-packs",
            action="store_true",
            help="Keep the copies of received transfer packs (redundant once packed)",
        )
        command.add_argument(
            "--prune",
            choices=("retention", "never", "now"),
            default="retention",
            help="Delete unreachable objects: 'retention' (default since 0.39) only those "
            "outside the retention.toml window, 'now' everything past prune's safety "
            "floor, 'never' none. Held objects are always kept. See `tine repo storage retention`",
        )
        command.add_argument("--json", action="store_true")
        change = command.add_mutually_exclusive_group()
        change.add_argument(
            "--upgrade",
            action="store_true",
            help="Opt in to storage version 3 (smaller packs; opentine 0.12 and older "
            "then refuse the repository until --downgrade)",
        )
        change.add_argument(
            "--downgrade",
            action="store_true",
            help="Rewrite every pack for storage version 2, which opentine 0.11-0.12 read",
        )
        refs = command.add_mutually_exclusive_group()
        refs.add_argument(
            "--pack-refs",
            action="store_true",
            help="Opt in to packed-refs (one file for every ref; opentine 0.36 and older "
            "then refuse the repository until --unpack-refs)",
        )
        refs.add_argument(
            "--unpack-refs", action="store_true", help="Write every ref loose again (0.36 reads)"
        )
        add_pack_form_flags(command)
        if name == "gc":
            add_sweep_flags(command)
    add_archive_parsers(sub, _CODECS)
    compress = sub.add_parser(
        "compress", help="Rewrite .tine files compressed (or plain with --decompress)"
    )
    compress.add_argument("paths", nargs="+", help=".tine files, or directories of them")
    compress.add_argument(
        "--decompress",
        action="store_true",
        help="Write plain JSON, which opentine releases before 0.11 can read",
    )
    add_json(compress, "the sizes before and after (tine-cli-compress-1)")


def cmd_gc(args: argparse.Namespace) -> None:
    from opentine.repository._gc import gc

    if getattr(args, "sweep_expired", False):
        return cmd_sweep(args)
    try:
        # Prune first: packing re-dates what it packs, so nothing would look old after.
        pruned = None if args.prune == "never" else _prune_now(args)
        result = _gc_run(gc, args)
    except (OSError, ValueError) as exc:  # KernelError is a ValueError
        _refuse(exc)
    _report_gc(args, result, pruned)


def _prune_now(args: argparse.Namespace):
    """``tine prune --delete`` at its floor (MIN_GRACE), holds kept; by default (0.39)
    also inside the retention policy's window."""
    from opentine._retention import RetentionPolicy
    from opentine.repository._gc_prune import prune

    repo = _repo(args.repo)
    retained = None if args.prune == "now" else RetentionPolicy.for_repo(repo).retained
    return prune(repo, delete=True, min_age=0, retained=retained)


def _gc_run(gc, args: argparse.Namespace):
    from opentine.repository import _gc_refs

    repo = _repo(args.repo)
    if args.pack_refs:
        _gc_refs.enable(repo)  # descriptor first; gc then folds the loose refs
    rewrite = opt_in(repo, args)  # descriptor first; the repack below writes the form
    result = gc(
        repo,
        repack=args.command == "repack" or rewrite,
        codec=args.codec,
        keep_transfer_packs=args.keep_transfer_packs,
        upgrade=args.upgrade or rewrite,
        downgrade=args.downgrade,
        **({} if args.level is None else {"level": args.level}),
    )
    if args.unpack_refs:
        _gc_refs.disable(repo)
    opt_out(repo, args)
    return result


def _report_gc(args: argparse.Namespace, result, pruned=None) -> None:
    if args.json:
        extra = {} if pruned is None else {"pruned": pruned.deleted}
        print(json.dumps({**result.__dict__, **extra}, sort_keys=True))
        return
    if pruned is not None:
        console.print(f"[{BRAND}]# Pruned[/] {pruned.deleted} unreachable object(s)")
    console.print(
        f"[{BRAND}]# Packed[/] {result.packed} object(s) with {result.codec}: "
        f"{_size(result.bytes_before)} → {_size(result.bytes_after)} "
        f"(on disk {_size(result.disk_before)} → {_size(result.disk_after)})"
    )
    if args.upgrade or args.downgrade:
        version = 3 if args.upgrade else 2
        console.print(f"  repository is now at storage version {version}")
    if result.refs_packed:
        console.print(f"  packed {result.refs_packed} loose ref(s) into packed-refs")
    if result.removed_transfer_packs:
        console.print(f"  removed {result.removed_transfer_packs} received transfer pack copy(ies)")


def _artifacts(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    for value in paths:
        path = Path(value)
        if path.is_dir():
            found.extend(sorted(p for p in path.rglob("*.tine") if p.is_file()))
        else:
            found.append(path)
    return found


def cmd_compress(args: argparse.Namespace) -> None:
    from opentine._codec_io import recompress

    before = after = changed = 0
    paths = _artifacts(args.paths)
    for path in paths:
        try:
            old, new = recompress(path, decompress=args.decompress)
        except (OSError, ValueError) as exc:
            fail(f"{path}: {exc}", cause=exc)
        before, after, changed = before + old, after + new, changed + (old != new)
    if wants_json(args):
        emit({"command": "compress", "decompressed": args.decompress, "files": len(paths),
              "changed": changed, "bytes_before": before, "bytes_after": after})  # fmt: skip
        return
    verb = "Decompressed" if args.decompress else "Compressed"
    console.print(f"[{BRAND}]# {verb}[/] {changed} file(s): {_size(before)} → {_size(after)}")


def _fanout(args: argparse.Namespace) -> None:
    from opentine.commands.fanout import cmd_fanout

    cmd_fanout(args)


def _worktree(args: argparse.Namespace) -> None:
    from opentine.commands.worktree import cmd_worktree

    cmd_worktree(args)


STORAGE_COMMANDS = {
    **DU_COMMANDS,
    **HOLD_COMMANDS,
    **RETENTION_COMMANDS,
    **OP_COMMANDS,
    **WATCH_COMMANDS,
    "fan-out": _fanout,
    "worktree": _worktree,
    "archive": cmd_archive,
    "compress": cmd_compress,
    "gc": cmd_gc,
    "repack": cmd_gc,
}
