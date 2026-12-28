"""Deep repository integrity and event-DAG verification."""

from __future__ import annotations

import os
import re
import stat
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import TYPE_CHECKING

from opentine.kernel import KernelError, ObjectEnvelope, parse_oid, verify_object
from opentine.repository._annotations import validate_annotation_chain
from opentine.repository._pack_write import verify_packs
from opentine.repository._paths import internal_path
from opentine.repository._refs import validate_ref_oid, validate_ref_target
from opentine.repository._run_graph import validate_event_metrics, validate_run_graph
from opentine.repository._semantic_view import SemanticView
from opentine.repository.pack import MAX_PACK_BYTES, inspect_pack

if TYPE_CHECKING:
    from opentine.repository.store import Repo

_PACK_NAME = re.compile(r"^([0-9a-f]{64})\.pack$")
_LOCAL_PACK = re.compile(r"^[0-9a-f]{64}\.(tpk|tidx)$")
# A killed writer's pack staging file (``mkstemp`` next to its target); nothing else.
_PACK_STAGING = re.compile(r"^\.[0-9a-f]{64}\.(tpk|tidx|pack)\.[a-z0-9_]{8}(\.tmp)?$")
_MAX_FSCK_PACKS = 1_000
_MAX_FSCK_PACK_BYTES = 1024 * 1024 * 1024


@dataclass(frozen=True)
class FsckResult:
    ok: bool
    objects: int
    refs: int
    errors: tuple[str, ...]
    #: Objects verified; fewer than ``objects`` when a budget stopped the walk.
    checked: int = 0
    complete: bool = True
    #: 0.46: purged blobs (a tombstone, no bytes) -- reported, never an error.
    content_unavailable: tuple[str, ...] = ()
    #: Tombstones received from elsewhere, not checked under a trusted key; not an error.
    tombstones_unverified: tuple[str, ...] = ()


def _cycle_errors(repo: SemanticView, oids: list[str]) -> list[str]:
    parents: dict[str, list[str]] = {}
    for oid in oids:
        if oid.startswith("event:"):
            try:
                payload = repo.get(oid).payload()
            except (KernelError, OSError):
                continue
            parents[oid] = [
                *(payload.get("parent_ids") or []),
                *(payload.get("causal_ids") or []),
            ]
    children: dict[str, list[str]] = defaultdict(list)
    degrees = {oid: 0 for oid in parents}
    for child, values in parents.items():
        for parent in values:
            if parent in parents:
                children[parent].append(child)
                degrees[child] += 1
    ready = deque(oid for oid, degree in degrees.items() if degree == 0)
    while ready:
        for child in children[ready.popleft()]:
            degrees[child] -= 1
            if degrees[child] == 0:
                ready.append(child)
    cycles = sorted(oid for oid, degree in degrees.items() if degree)
    return [f"event graph cycle reachable from {oid}" for oid in cycles]


def _pack_errors(repo: Repo) -> list[str]:
    errors: list[str] = []
    directory = internal_path(repo.path, "packs")
    total = 0
    try:
        with os.scandir(directory) as stream:
            names = []
            for entry in stream:
                names.append(entry.name)
                if len(names) > _MAX_FSCK_PACKS:
                    raise KernelError("pack count exceeds the fsck verification limit")
    except FileNotFoundError:
        # packs/ ships empty, so version control drops it; on read-only media
        # Repo.open cannot heal it back. An absent directory holds no packs to
        # verify — reporting it would flunk a healthy repository.
        return []
    except (KernelError, OSError) as exc:
        return [f"packs: {exc}"]
    errors.extend(verify_packs(repo.path))  # local .tpk/.tidx packs (tine gc)
    for name in sorted(names):
        match = _PACK_NAME.fullmatch(name)
        if _LOCAL_PACK.fullmatch(name) or _PACK_STAGING.fullmatch(name):
            continue
        if not match:
            errors.append(f"pack {name}: invalid pack filename")
            continue
        try:
            path = internal_path(repo.path, "packs", name)
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise KernelError("stored pack is not a private regular file")
                total += info.st_size
                if info.st_size > MAX_PACK_BYTES or total > _MAX_FSCK_PACK_BYTES:
                    raise KernelError("stored packs exceed the fsck verification byte limit")
                with os.fdopen(fd, "rb") as handle:
                    fd = -1
                    data = handle.read(MAX_PACK_BYTES + 1)
            finally:
                if fd >= 0:
                    os.close(fd)
            pack_id, objects, _ = inspect_pack(data)
            if pack_id != f"sha256:{match.group(1)}":
                raise KernelError("pack filename does not match its verified id")
            for oid, raw in objects:
                if repo.raw(oid) != raw:
                    raise KernelError(f"packed object does not match loose object: {oid}")
        except (KeyError, KernelError, OSError) as exc:
            errors.append(f"pack {name}: {exc}")
    return errors


def _layout_errors(repo: Repo) -> list[str]:
    """Ref files ``list_refs`` skips by design, and an unreadable unadopted record.

    ``list_refs`` ignores a file that is not a legal ref name (a stray
    ``.DS_Store`` must not make every ref unreadable), so fsck reports it here --
    except dot-files, which are operating-system litter, not attempted refs;
    and a corrupt ``unadopted`` record breaks every load of a run that has no
    annotation ref while every object still verifies.
    """
    from opentine.repository._paths import internal_files, internal_path
    from opentine.repository._unadopted import read_unadopted

    errors: list[str] = []
    root = internal_path(repo.path, "refs")
    for path in sorted(internal_files(repo.path, "refs")):
        name = path.relative_to(root).as_posix()
        # Lock files are transient; dot-files are OS litter (.DS_Store, ._x).
        if name.casefold().endswith(".lock") or path.name.startswith("."):
            continue
        try:
            repo._ref_name(name)
        except ValueError as exc:
            errors.append(f"ref file {name!r}: not a legal ref name ({exc})")
    try:
        from opentine.repository._packed_refs import read_packed

        read_packed(repo.path)
    except (KernelError, OSError) as exc:
        errors.append(f"packed-refs: {exc}")
    try:
        read_unadopted(repo.path, strict=True)
    except (KernelError, OSError, ValueError) as exc:
        errors.append(f"unadopted: {exc}")
    return errors


def _check_upgraded_from(payload: object) -> None:
    """A run's ``upgraded_from`` (SPEC 9.9), when present, must be well formed."""
    if isinstance(payload, dict) and "upgraded_from" in payload:
        from opentine._provenance_v4 import require_upgraded_from

        require_upgraded_from(payload["upgraded_from"])


def fsck(
    repo: Repo, *, deep: bool = True, budget: float | None = None, max_objects: int | None = None
) -> FsckResult:
    """Verify objects, refs and layout; *budget* seconds or *max_objects* stop the
    object walk early (``complete`` false), skipping the whole-graph cycle check."""
    errors: list[str] = []
    deadline = None if budget is None else time.monotonic() + budget
    checked = 0
    view = SemanticView(repo)
    oids = repo.iter_oids()
    try:
        for oid in repo.shallow_oids():
            parse_oid(oid)
    except (KernelError, OSError, UnicodeError) as exc:
        errors.append(f"shallow: {exc}")
    for oid in oids:
        if (max_objects is not None and checked >= max_objects) or (
            deadline is not None and time.monotonic() >= deadline
        ):
            break
        checked += 1
        try:
            verify_object(repo.raw(oid), oid, repo._link_exists if deep else None)
            envelope = ObjectEnvelope.decode(repo.raw(oid), oid)
            validate_annotation_chain(view, envelope)
            validate_event_metrics(envelope)
            if deep and oid.startswith("run:"):
                validate_run_graph(view, envelope)
                _check_upgraded_from(envelope.payload())
        except (KernelError, OSError, ValueError) as exc:
            errors.append(f"{oid}: {exc}")
    try:
        refs = repo.list_refs()
    except (KernelError, OSError, UnicodeError, ValueError) as exc:
        errors.append(f"refs: {exc}")
        refs = {}
    for name, oid in refs.items():
        try:
            repo._ref_name(name)
            parse_oid(oid)
            if not repo.has(oid):
                errors.append(f"ref {name}: missing {oid}")
                continue
            target = view.get(oid)
            validate_ref_target(name, target.object_type, target.payload())
            validate_ref_oid(name, oid)
        except (KernelError, ValueError) as exc:
            errors.append(f"ref {name}: {exc}")
            continue
    errors.extend(_layout_errors(repo))
    complete = checked == len(oids)
    if deep:
        errors.extend(_pack_errors(repo))
        errors.extend(_cycle_errors(view, oids) if complete else ())
    tombs = _tombs(repo, errors)  # may add an error: before ``ok``
    ok = not errors
    return FsckResult(ok, len(oids), len(refs), tuple(errors), checked, complete, *tombs)


def _tombs(repo: Repo, errors: list[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Tombstoned blobs whose bytes are gone; a corrupt file is an error. Then the unverified."""
    from opentine.repository import _tombstones

    found = []
    for oid in _tombstones.listed(repo):
        try:
            _tombstones.read(repo, oid)
        except (KernelError, OSError, ValueError) as exc:
            errors.append(f"tombstone {oid}: {exc}")
            continue
        if not repo.has(oid):
            found.append(oid)
    return tuple(found), tuple(_tombstones.unverified(repo))
