"""``tine gc`` / ``tine repack``: move loose objects into compressed packs.

The pack is written and read back object by object before anything loose is
removed, so an interrupted gc leaves every object readable (at worst twice). A
repository is upgraded to descriptor version 2 the first time it is packed:
earlier releases then refuse it cleanly instead of failing on a packed object.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path

from opentine import _codec
from opentine._trace import event as trace
from opentine.kernel import KernelError
from opentine.repository import _winretry
from opentine.repository._autopack import merge_candidates, pack_sizes
from opentine.repository._autopack_format import pinned
from opentine.repository._config import (
    STORAGE_V3,
    STORAGE_VERSION,
    STORAGE_VERSIONS,
    V3_NOTE,
    read_config,
    rewrite_config,
    storage_codec,
    storage_version,
)
from opentine.repository._gc_drop import drop_pack, shadowed
from opentine.repository._gc_refs import housekeep
from opentine.repository._gc_tidy import old_loose, remove_empty_dir, sweep_empty_fanout
from opentine.repository._lockfile import acquire
from opentine.repository._pack_write import load_pack, write_pack
from opentine.repository._packs import oid_of, pack_set
from opentine.repository._paths import internal_path
from opentine.repository._reap import reap_temp
from opentine.repository._types import Json, Repo

GC_LEVEL = 19  # packs are written once and read many times
FOOTPRINT_DIRS = ("objects", "packs", "dicts", "refs", "logs", "fanouts", "txn")


@dataclass(frozen=True)
class GcResult:
    packed: int
    removed_loose: int
    removed_packs: int
    removed_transfer_packs: int
    bytes_before: int
    bytes_after: int
    disk_before: int
    disk_after: int
    codec: str
    reaped_temp: int = 0  # stale staging files of killed writers (X18, 0.37)
    refs_packed: int = 0  # loose ref files folded into packed-refs


def footprint(tine: Path) -> tuple[int, int]:
    """(file bytes, allocated disk bytes) of objects, packs, refs, reflogs and state."""
    total = disk = 0
    for name in FOOTPRINT_DIRS:
        for directory, _, files in os.walk(internal_path(tine, name)):
            for file in files:
                try:
                    info = os.lstat(os.path.join(directory, file))
                except FileNotFoundError:  # a writer's temporary file, renamed meanwhile
                    continue
                total += info.st_size
                disk += getattr(info, "st_blocks", 0) * 512 or info.st_size
    return total, disk


def enable_storage(repo: Repo, codec: str) -> None:
    """Upgrade a version-1 descriptor to version 2 with *codec*, keeping other keys."""

    def change(config: Json) -> bool:
        plain = config.get("version") not in STORAGE_VERSIONS
        if plain:
            config.update(version=STORAGE_VERSION, storage={"compression": codec})
        return plain

    # Under config_lock (as every descriptor rewrite is): mark_v4 cannot race it.
    repo._storage_codec = storage_codec(rewrite_config(repo.path, change))


def set_storage_version(repo: Repo, version: int, codec: str) -> None:
    """Write descriptor *version* (2 or 3), keeping every other key."""

    def change(config: Json) -> bool:
        config.update(version=version, storage={"compression": codec})
        config.pop("note", None)
        config.update({"note": V3_NOTE} if version == STORAGE_V3 else {})
        if version != STORAGE_V3:  # 0.58: auto-pack never undoes a downgrade
            config["auto_pack"] = pinned(config.get("auto_pack"))
        return True

    rewrite_config(repo.path, change)
    repo._storage_codec = codec


def pack_format(repo: Repo) -> int:
    """The pack format a write uses now: 3 in a v3 repository, else 1 (never cached)."""
    descriptor = internal_path(repo.path, "config.json")
    return 3 if storage_version(read_config(descriptor)) == STORAGE_V3 else 1


def _loose_oids(repo: Repo, min_age: float = 0.0, own: frozenset[str] = frozenset()) -> list[str]:
    return sorted(old_loose(repo.path, min_age, own=own))


def _remove_loose(repo: Repo, oid: str) -> None:
    # The emptied fan-out directory goes too; a racing writer recreates it.
    path = repo._object_path(oid)
    _winretry.unlink(path)  # a reader may still hold it open (Windows)
    remove_empty_dir(path.parent)


@contextmanager
def gc_lock(root: Path) -> Iterator[None]:
    """One gc or repack at a time per repository.

    Two concurrent packers could each delete loose objects the other has not
    yet packed and published. The lock is a file created exclusively that
    records pid/host/time; a crashed gc's lock is taken over once its process is
    provably gone on this host (never by age); ``OPENTINE_GC_BREAK_LOCK=1`` overrides.
    """
    path = internal_path(root, "gc.lock")
    if os.environ.get("OPENTINE_GC_BREAK_LOCK") == "1":
        path.unlink(missing_ok=True)
    try:
        fd = acquire(path, 0o600)
    except FileExistsError:
        raise KernelError(
            f"another tine gc is running on this repository ({path}); if none is, "
            "delete that file or set OPENTINE_GC_BREAK_LOCK=1"
        ) from None
    try:
        os.close(fd)
        yield
    finally:
        _winretry.unlink(path)  # contenders read the stamp briefly (Windows)


def gc(
    repo: Repo,
    *,
    repack: bool = False,
    codec: str | None = None,
    level: int | None = GC_LEVEL,
    keep_transfer_packs: bool = False,
    min_age: float = 0.0,
    merge_packs: list[str] | None = None,
    upgrade: bool = False,
    downgrade: bool = False,
    own: frozenset[str] = frozenset(),
) -> GcResult:
    """Pack loose objects (*min_age* s old or older); never delete one (``--prune=now``: prune).

    ``repack`` also rewrites every pack; *merge_packs* rewrites just those (default:
    the small packs :func:`merge_candidates` picks, so pack lookups stay bounded).
    ``upgrade`` moves the repository to storage version 3 and rewrites every
    pack in that format; ``downgrade`` rewrites every pack in the version-1
    pack format and returns the descriptor to version 2 (what 0.11-0.12 read).
    Neither ever happens implicitly. *own* oids are packed whatever their age.
    *level* applies to the chosen codec (zlib caps at 9); stale temp files go (X18).
    """
    if upgrade and downgrade:
        raise ValueError("choose one of --upgrade and --downgrade")
    configured = getattr(repo, "_storage_codec", None)
    chosen = codec or (configured if configured not in (None, "none") else None)
    chosen = chosen or _codec.default_codec()
    if not _codec.available(chosen):
        raise ValueError(f"{chosen} is not available; install opentine[zstd] or pass --codec zlib")
    with gc_lock(repo.path):
        # Already v3 with only format-3 packs: --upgrade has nothing to rewrite.
        rewrite = repack or downgrade or (upgrade and not _is_v3(repo, chosen))
        if upgrade:  # descriptor first: a crash leaves a v3 repo holding v1 packs
            set_storage_version(repo, STORAGE_V3, chosen)
        if merge_packs is None and not rewrite:  # 0.86.1: a plain gc keeps packs <= MAX_PACKS
            merge_packs = merge_candidates(pack_sizes(repo.path))
        args = (repo, rewrite, chosen, level, keep_transfer_packs)
        result = _gc_locked(*args, (min_age, own), merge_packs, 1 if downgrade else None)
        if downgrade:  # descriptor last: until then 0.12 must keep refusing
            set_storage_version(repo, STORAGE_VERSION, chosen)
        trace("gc", auto=False, packed=result.packed)
        return replace(result, refs_packed=housekeep(repo), reaped_temp=reap_temp(repo.path))


def _is_v3(repo: Repo, codec: str) -> bool:
    config = read_config(internal_path(repo.path, "config.json"))
    if storage_version(config) != STORAGE_V3 or repo._storage_codec != codec:
        return False
    packs = pack_set(repo.path)
    packs.refresh()
    return set(packs.blocks) <= set(packs.v3)


def _gc_locked(
    repo: Repo, repack: bool, chosen: str, level: int | None, keep_transfer_packs: bool,
    selection: tuple[float, frozenset[str]], merge_packs: list[str] | None, fmt: int | None,
) -> GcResult:  # fmt: skip
    before = footprint(repo.path)
    enable_storage(repo, chosen)
    packs = pack_set(repo.path)
    packs.refresh()
    held = {place[0] for place in packs.where.values()}
    old_packs = sorted(held if repack else held & set(merge_packs or ()))
    loose = _loose_oids(repo, *selection)  # (min_age, own oids)
    carried = {oid for oid, place in packs.where.items() if place[0] in old_packs}
    # Packed objects are read in block order: a run delta then resolves from the
    # snapshot read just before it, not from its block's start (0.14.1).
    raws: dict[str, bytes] = {}
    for oid in [*packs.in_block_order(sorted(carried)), *sorted(set(loose) - carried)]:
        raws[oid] = raw = repo.raw(oid)
        if oid_of(raw) != oid:
            raise KernelError(f"refusing to pack a corrupt object: {oid}")
    objects = sorted(raws.items())
    removed_packs, digest = 0, None
    if objects:
        digest = write_pack(repo.path, objects, chosen, level, fmt or pack_format(repo))
        check = load_pack(repo.path, digest)
        expected = dict(objects)
        for oid in check.in_block_order():  # read back before anything is deleted
            if check.read(oid) != expected.get(oid):
                raise KernelError(f"new pack does not return {oid}; nothing was removed")
        for oid in loose:
            _remove_loose(repo, oid)
        for old in old_packs:  # a pack a reader still holds is left for a later gc
            removed_packs += old != digest and drop_pack(repo.path, old)
    for old in shadowed(packs, held, digest):  # duplicates such a gc left behind
        removed_packs += drop_pack(repo.path, old)
    transfer = 0
    if not keep_transfer_packs:
        # Received transfer packs are kept only as a copy of what arrived; every
        # object in them is installed, so the copy is redundant once packed.
        directory = internal_path(repo.path, "packs")
        for name in sorted(os.listdir(directory)) if directory.exists() else []:
            if name.endswith(".pack"):
                internal_path(repo.path, "packs", name).unlink()
                transfer += 1
    packs.refresh()
    sweep_empty_fanout(repo.path)
    after = footprint(repo.path)
    return GcResult(
        len(objects), len(loose), removed_packs, transfer, *before[:1], after[0],
        before[1], after[1], chosen)  # fmt: skip
