"""Single-file, self-verifying bundles of runs: ``tine bundle create|verify|unbundle``.

Layout (all integers big-endian)::

    b"TINEBUNDLE1\\n" | sha256(body) (32 bytes) | body
    body = len(manifest) (4 bytes) | manifest (canonical JSON) | pack

The manifest is ``{"format", "pack", "pack_bytes", "refs"}``: the pack's sha256,
its length and ``ref name -> object id``; since 0.26, plus ``signatures`` when a
bundled run has ``tine-sig/3`` sidecar blocks (``_bundle_sigs``); since 0.46,
``tombstones`` and ``redacted_public`` (``_bundle_extra``). The pack is
an ordinary transfer pack (``create_pack``), so it carries each run's
associations -- annotations and attestations -- as a fetch would. A bundle is
untrusted input: every size is capped, every ref name passes
:func:`normalize_ref`, every digest is checked and every ref target must be
inside the pack before anything is written.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from opentine import _bundle_extra, _bundle_sigs, _not_found
from opentine._bundle_extra import NAME as _NAME
from opentine._bundle_extra import namespace, tracking_ref
from opentine.commands.git_sync import is_ancestor
from opentine.kernel import KernelError, _parse_int, canonical_json, parse_oid, validate_json_shape
from opentine.repo import Repo
from opentine.repository import _pack5, _pack6_build
from opentine.repository._pack4 import V3
from opentine.repository._pack5 import V5
from opentine.repository._pack_fit import fitted_pack
from opentine.repository._refs import normalize_ref, validate_ref_oid
from opentine.repository.pack import MAX_PACK_BYTES, inspect_pack

MAGIC = b"TINEBUNDLE1\n"
FORMAT = "opentine-bundle/1"
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_REFS = 10_000
MAX_BUNDLE_BYTES = len(MAGIC) + 32 + 4 + MAX_MANIFEST_BYTES + MAX_PACK_BYTES
_KEYS = {"format", "pack", "pack_bytes", "refs"}  # + "signatures" (0.26), "transparency" (0.44)
_OPTIONAL = {"signatures", "transparency", "tombstones", "redacted_public"}  # + 0.46 two


class BundleError(ValueError):
    """The bundle is malformed, tampered with, oversized or unsafe to import."""


@dataclass(frozen=True)
class Verified:
    digest: str
    refs: dict[str, str]
    pack: bytes
    pack_id: str
    objects: int
    signatures: dict = field(default_factory=dict)
    transparency: list = field(default_factory=list)  # 0.44: tlog receipts, unchecked here
    tombstones: list = field(default_factory=list)  # 0.46: of purged shallow boundaries
    redacted_public: dict | None = None  # 0.46: the opentine.redacted-copy record


def create(
    repo: Repo, refs: list[str] | None = None, *, pack_format: str = V3, transparency: bool = False
) -> bytes:
    """Bundle *refs* (default: every local ref outside ``remotes/``) and their objects."""
    local = repo.list_refs()
    if refs:
        chosen = {}
        for name in refs:
            normalized = normalize_ref(name if "/" in name else f"heads/{name}")
            if normalized not in local:
                raise _not_found.RefNotFound(f"no such ref: {name}")
            chosen[normalized] = local[normalized]
    else:
        chosen = {k: v for k, v in local.items() if not k.startswith("remotes/")}
    if not chosen:
        raise ValueError("nothing to bundle: name refs or pass --all in a repository with refs")
    return create_refs(repo, chosen, pack_format=pack_format, transparency=transparency)


def create_refs(repo: Repo, chosen: dict[str, str], *, pack_format: str = V3,
                transparency: bool = False, received: bool = False) -> bytes:  # fmt: skip
    """Bundle exactly the ``ref name -> object id`` mapping *chosen*.

    The pack is ``TINEPACK3``, which every reader since 0.11 opens, unless
    *pack_format* asks for ``TINEPACK5`` (0.37+) or ``TINEPACK6`` (0.81+, opt-in).
    *received* also carries tombstones nobody has verified: a tenant export does.
    """
    if pack_format not in (V3, V5, V6 := _pack6_build.V6):
        raise ValueError(f"bundles carry {V3}, {V5} or {V6}, not {pack_format!r}")
    pack, carried = fitted_pack(repo, sorted(set(chosen.values())), [])
    extra = {
        "signatures": _bundle_sigs.collect(repo, carried),  # tine-sig/3 sidecars travel too
        "tombstones": _bundle_extra.tombstones_for(repo, pack, received=received),  # 0.46
    }
    if transparency:  # opt-in: readers before 0.44 refuse the extra manifest key
        from opentine._transparency import receipts_for

        extra["transparency"] = receipts_for(repo.path, chosen)
    if pack_format == V5:
        pack = _pack5.from_v3(pack, slim=True)  # written once, kept: smallest form
    elif pack_format == V6:
        pack = _pack6_build.from_v3(pack)
    return assemble(pack, chosen, extra)


def assemble(pack: bytes, chosen: dict[str, str], extra: dict) -> bytes:
    """The bundle bytes of *pack*, its refs and the non-empty optional keys in *extra*."""
    fields = {
        "format": FORMAT,
        "pack": "sha256:" + hashlib.sha256(pack).hexdigest(),
        "pack_bytes": len(pack),
        "refs": dict(sorted(chosen.items())),
        **{key: value for key, value in extra.items() if value or key == "transparency"},
    }
    manifest = canonical_json(fields)
    body = len(manifest).to_bytes(4, "big") + manifest + pack
    return MAGIC + hashlib.sha256(body).digest() + body


def read_file(path: str | Path, limit: int = MAX_BUNDLE_BYTES) -> bytes:
    """Read a bundle file in binary mode, refusing anything over *limit* bytes."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise BundleError("bundle is not a regular file")
        if info.st_size > limit:
            raise BundleError("bundle exceeds the maximum size")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise BundleError("bundle exceeds the maximum size")
    return data


def _manifest(raw: bytes) -> dict:
    try:
        validate_json_shape(raw)
        payload = json.loads(raw, parse_int=_parse_int)
        if canonical_json(payload) != raw:
            raise BundleError("bundle manifest is not canonical")
    except (KernelError, ValueError, RecursionError, UnicodeDecodeError) as exc:
        raise BundleError(f"invalid bundle manifest: {exc}") from None
    if not isinstance(payload, dict) or set(payload) - _OPTIONAL != _KEYS:
        raise BundleError("invalid bundle manifest shape")
    if payload["format"] != FORMAT:
        raise BundleError(f"unsupported bundle format: {str(payload['format'])[:40]!r}")
    if not isinstance(payload["refs"], dict) or len(payload["refs"]) > MAX_REFS:
        raise BundleError("invalid or excessive bundle refs")
    return payload


def verify(data: bytes) -> Verified:
    """Check a bundle completely without touching any repository."""
    if len(data) > MAX_BUNDLE_BYTES:
        raise BundleError("bundle exceeds the maximum size")
    if not data.startswith(MAGIC) or len(data) < len(MAGIC) + 36:
        raise BundleError("not an opentine bundle (bad magic or truncated)")
    expected, body = data[len(MAGIC) : len(MAGIC) + 32], data[len(MAGIC) + 32 :]
    if hashlib.sha256(body).digest() != expected:
        raise BundleError("bundle checksum mismatch (truncated or tampered)")
    size = int.from_bytes(body[:4], "big")
    if size > MAX_MANIFEST_BYTES or 4 + size > len(body):
        raise BundleError("bundle manifest length is invalid")
    manifest = _manifest(body[4 : 4 + size])
    pack = body[4 + size :]
    if manifest["pack_bytes"] != len(pack):
        raise BundleError("bundle pack length mismatch")
    if manifest["pack"] != "sha256:" + hashlib.sha256(pack).hexdigest():
        raise BundleError("bundle pack digest mismatch")
    try:
        pack_id, objects, shallow = inspect_pack(pack)
    except KernelError as exc:
        raise BundleError(f"bundle pack is invalid: {exc}") from None
    present = {oid for oid, _ in objects}
    refs: dict[str, str] = {}
    tracked: dict[str, str] = {}  # heads/x and x both land on remotes/<name>/x
    for name, oid in manifest["refs"].items():
        try:
            normalized = normalize_ref(name)
            if normalized != name or name.startswith("remotes/") or not isinstance(oid, str):
                raise ValueError(f"invalid ref name: {name!r}")
            parse_oid(oid)
            validate_ref_oid(name, oid)
        except (KernelError, ValueError) as exc:
            raise BundleError(f"unsafe bundle ref: {exc}") from None
        if oid not in present:
            raise BundleError(f"bundle ref {name} points outside the bundle")
        other = tracked.setdefault(name.removeprefix("heads/"), name)
        if other != name:
            raise BundleError(f"bundle refs {other} and {name} collide on one tracking ref")
        refs[name] = oid
    signatures = _bundle_sigs.check(manifest.get("signatures", {}), present)
    receipts = manifest.get("transparency", [])
    if not isinstance(receipts, list) or len(receipts) > MAX_REFS:
        raise BundleError("invalid bundle transparency receipts")
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    tombs, copy = _bundle_extra.check(manifest, shallow, refs)
    return Verified(digest, refs, pack, pack_id, len(objects), signatures, receipts, tombs, copy)


def unbundle(repo: Repo, data: bytes, name: str, *, force: bool = False) -> dict:
    """Import a verified bundle; refs land under ``remotes/<name>/``. All or nothing."""
    checked = verify(data)
    if not _NAME.fullmatch(name):
        raise BundleError(f"invalid bundle namespace: {name!r}")
    result = repo.import_pack(checked.pack)
    local = repo.list_refs()
    rows: list[tuple[str, str, str | None]] = []
    unchanged = []
    for ref, oid in sorted(checked.refs.items()):
        target = tracking_ref(name, ref)
        old = local.get(target)
        if old == oid:
            unchanged.append(target)
            continue
        if old is not None and not force and not is_ancestor(repo, old, oid):
            raise BundleError(f"{target} would not fast-forward ({old} -> {oid}); use --force")
        rows.append((target, oid, old))
    if rows:
        repo.update_refs(rows, actor="bundle")
    _bundle_sigs.install(repo, checked.signatures)  # only once the refs landed
    _bundle_extra.install(repo, checked.tombstones)
    return {
        "bundle": checked.digest,
        "pack": result.pack_id,
        "objects": len(result.objects),
        "updated": {ref: oid for ref, oid, _ in rows},
        "unchanged": unchanged,
    }


__all__ = [
    "MAX_BUNDLE_BYTES",
    "BundleError",
    "Verified",
    "assemble",
    "create",
    "create_refs",
    "namespace",
    "read_file",
    "tracking_ref",
    "unbundle",
    "verify",
]
