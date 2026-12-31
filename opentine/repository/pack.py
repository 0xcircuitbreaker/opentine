"""Deterministic v3 packs and negotiation; also reads TINEPACK4-6 (``_pack4``-``_pack6``)."""

from __future__ import annotations

import base64
import hashlib
import json
import zlib
from dataclasses import dataclass
from typing import TYPE_CHECKING

from opentine.kernel import (
    KernelError,
    ObjectEnvelope,
    canonical_json,
    parse_oid,
    validate_json_shape,
    validate_links,
)
from opentine.repository import _pack4, _pack5, _pack6
from opentine.repository._pack_base64 import packed_bytes
from opentine.repository._pack_walk import include_associations, walk
from opentine.repository._semantic_view import semantic_view
from opentine.repository._tips import MAX_TIPS, checked_ids, met_tips
from opentine.repository._traversal import MAX_TRAVERSAL_OBJECTS

if TYPE_CHECKING:
    from opentine.repository.store import Repo

MAGIC = b"TINEPACK3\0"
#: Caps for the compressed transfer and decompressed manifest. The manifest stores
#: object bytes as base64, so 256 MiB still permits roughly 190 MiB of raw objects.
MAX_PACK_BYTES = 256 * 1024 * 1024
MAX_PACK_BODY_BYTES = 256 * 1024 * 1024
MAX_PACK_OBJECTS = MAX_TRAVERSAL_OBJECTS
#: Fetch response header: how many runs' associations did not fit in the pack.
OMITTED_HEADER = "Opentine-Associations-Omitted"
_DECOMPRESS_CHUNK = 64 * 1024


def minimum_upload_chunk(size: int) -> int:
    """Bound resumable-frame amplification while allowing small test/dev packs."""
    if type(size) is not int or size < 0:
        raise ValueError("upload size must be a non-negative integer")
    return min(64 * 1024, max(1, (size + 15) // 16))


def _bounded_decompress(data: bytes, limit: int) -> bytes:
    if type(limit) is not int or limit < 1:
        raise ValueError("pack body limit must be a positive integer")
    decompressor = zlib.decompressobj()
    body = bytearray()
    pending = data
    # Past end-of-stream zlib keeps a stale unconsumed_tail: stop at eof or spin.
    while pending and not decompressor.eof:
        remaining = limit + 1 - len(body)
        if remaining <= 0:
            raise KernelError("pack exceeds maximum decompressed size")
        body.extend(decompressor.decompress(pending, min(_DECOMPRESS_CHUNK, remaining)))
        pending = decompressor.unconsumed_tail
        if len(body) > limit:
            raise KernelError("pack exceeds maximum decompressed size")
    remaining = limit + 1 - len(body)
    body.extend(decompressor.flush(min(_DECOMPRESS_CHUNK, remaining)))
    if len(body) > limit:
        raise KernelError("pack exceeds maximum decompressed size")
    if not decompressor.eof or decompressor.unused_data:
        raise KernelError("pack has truncated or trailing compressed data")
    return bytes(body)


@dataclass(frozen=True)
class PackResult:
    pack_id: str
    objects: tuple[str, ...]
    bytes_written: int


def reachable(
    repo: Repo,
    wants: list[str],
    *,
    depth: int | None = None,
    include_associated: bool = True,
    omitted: list[str] | None = None,
    stop: frozenset[str] = frozenset(),
) -> list[str]:
    """Every object a pack for *wants* carries: the graph, then runs' associations.

    Associations are added only while they fit (see ``_pack_walk``); a run whose
    associations were left out, wholly or in part, is appended to *omitted*.
    The walk stops at *stop* (tips the receiver holds with their history, see
    ``_tips``); the runs it meets there still bring their associations.
    """
    if not isinstance(wants, list) or not all(isinstance(oid, str) for oid in wants):
        raise KernelError("pack wants must be a list of object ids")
    if len(wants) > MAX_PACK_OBJECTS or (
        depth is not None and (type(depth) is not int or depth < 0)
    ):
        raise KernelError("invalid or excessive pack negotiation request")
    for oid in wants:
        parse_oid(oid)
    repo = semantic_view(repo, max_source_bytes=MAX_PACK_BODY_BYTES)
    links: dict[str, tuple[str, ...]] = {}
    seen, runs = walk(repo, wants, set(stop), depth, MAX_PACK_OBJECTS, links_out=links)
    if include_associated:
        seen |= stop  # held by the receiver: counted, never sent
        runs += met_tips(stop, wants, links)
        include_associations(
            repo, runs, seen, depth, MAX_PACK_OBJECTS, omitted, MAX_PACK_BODY_BYTES, links
        )
    return sorted(seen - stop)


def negotiate(
    repo: Repo,
    wants: list[str],
    haves: list[str],
    *,
    depth: int | None = None,
    omitted: list[str] | None = None,
    tips: list[str] | None = None,
) -> list[str]:
    checked_ids(haves, "haves", MAX_PACK_OBJECTS)
    stop = frozenset(oid for oid in checked_ids(tips or [], "tips", MAX_TIPS) if repo.has(oid))
    available = set(reachable(repo, wants, depth=depth, omitted=omitted, stop=stop))
    return sorted(available - set(haves))


def create_pack(repo: Repo, oids: list[str], *, max_body: int = MAX_PACK_BODY_BYTES) -> bytes:
    if not isinstance(oids, list) or not all(isinstance(oid, str) for oid in oids):
        raise KernelError("pack objects must be a list of object ids")
    if type(max_body) is not int or max_body < 1 or len(oids) > MAX_PACK_OBJECTS:
        raise KernelError("invalid or excessive pack creation request")
    repo = semantic_view(repo, max_source_bytes=max_body)
    unique = sorted(set(oids))
    selected = set(unique)
    shallow_set: set[str] = set()
    for oid in unique:
        for link in validate_links(repo.get(oid)):
            if link in selected:
                continue
            shallow_set.add(link)
            if len(shallow_set) > MAX_PACK_OBJECTS:
                raise KernelError("pack exceeds maximum shallow object count")
    shallow = sorted(shallow_set)
    estimated = 128 + sum(len(oid) + 4 for oid in shallow)
    entries = []
    for oid in unique:
        encoded = base64.b64encode(repo.raw(oid)).decode("ascii")
        estimated += len(encoded) + len(oid) + 32
        if estimated > max_body:
            raise KernelError("pack exceeds maximum decompressed size")
        entries.append({"data": encoded, "id": oid})
    body = canonical_json({"objects": entries, "shallow": shallow, "version": 1})
    if len(body) > max_body:
        raise KernelError("pack exceeds maximum decompressed size")
    digest = hashlib.sha256(body).digest()
    packed = MAGIC + digest + zlib.compress(body, level=9)
    if len(packed) > MAX_PACK_BYTES:
        raise KernelError("pack exceeds maximum transfer size")
    return packed


def inspect_pack(
    data: bytes,
    *,
    max_body: int = MAX_PACK_BODY_BYTES,
    max_pack: int = MAX_PACK_BYTES,
    serve: bool = False,
) -> tuple[str, list[tuple[str, bytes]], list[str]]:
    if len(data) > max_pack:
        raise KernelError("pack exceeds maximum transfer size")
    if data.startswith(_pack4.MAGIC4):
        return _pack4.inspect(data, max_body=max_body, max_objects=MAX_PACK_OBJECTS)
    if data.startswith(_pack5.MAGIC5):
        return _pack5.inspect(data, max_body=max_body, max_objects=MAX_PACK_OBJECTS)
    if data.startswith(_pack6.MAGIC6):
        return _pack6.inspect(data, max_body=max_body, max_objects=MAX_PACK_OBJECTS, serve=serve)
    if not data.startswith(MAGIC) or len(data) < len(MAGIC) + 32:
        raise KernelError("invalid pack header")
    expected = data[len(MAGIC) : len(MAGIC) + 32]
    try:
        body = _bounded_decompress(data[len(MAGIC) + 32 :], max_body)
    except zlib.error as exc:
        raise KernelError("invalid compressed pack") from exc
    actual = hashlib.sha256(body).digest()
    if actual != expected:
        raise KernelError("pack checksum mismatch")
    validate_json_shape(body)
    try:
        payload = json.loads(body)
        canonical = canonical_json(payload)
    except (ValueError, RecursionError) as exc:
        raise KernelError("invalid pack manifest") from exc
    if not isinstance(payload, dict) or canonical != body:
        raise KernelError("non-canonical or unsupported pack")
    if set(payload) != {"objects", "shallow", "version"} or type(payload.get("version")) is not int:
        raise KernelError("non-canonical or unsupported pack")
    if payload["version"] != 1:
        raise KernelError("non-canonical or unsupported pack")
    if not isinstance(payload.get("objects"), list) or not isinstance(payload.get("shallow"), list):
        raise KernelError("invalid pack manifest")
    if len(payload["objects"]) > MAX_PACK_OBJECTS or len(payload["shallow"]) > MAX_PACK_OBJECTS:
        raise KernelError("pack exceeds maximum object count")
    objects: list[tuple[str, bytes]] = []
    for entry in payload.get("objects") or []:
        try:
            if not isinstance(entry, dict) or set(entry) != {"data", "id"}:
                raise ValueError("invalid entry shape")
            if type(entry["id"]) is not str:
                raise ValueError("entry id is not a string")
            raw = packed_bytes(entry["data"])
            ObjectEnvelope.decode(raw, entry["id"])
        except (KeyError, TypeError, ValueError) as exc:
            raise KernelError("invalid packed object") from exc
        objects.append((entry["id"], raw))
    shallow = list(payload.get("shallow") or [])
    object_ids = [oid for oid, _ in objects]
    if not all(isinstance(oid, str) for oid in shallow):
        raise KernelError("invalid shallow object id")
    if len(set(object_ids)) != len(object_ids) or len(set(shallow)) != len(shallow):
        raise KernelError("pack contains duplicate object ids")
    if set(object_ids) & set(shallow):
        raise KernelError("packed objects cannot also be shallow boundaries")
    for oid in shallow:
        parse_oid(oid)
    return f"sha256:{actual.hex()}", objects, shallow


def install_pack(
    repo: Repo,
    data: bytes,
    *,
    max_body: int = MAX_PACK_BODY_BYTES,
    max_pack: int = MAX_PACK_BYTES,
) -> PackResult:
    pack_id, objects, shallow = inspect_pack(data, max_body=max_body, max_pack=max_pack)
    from opentine.repository._pack_install import install_inspected

    written = install_inspected(
        repo,
        data,
        pack_id,
        objects,
        shallow,
        max_body=max_body,
        max_pack=max_pack,
    )
    return PackResult(pack_id, tuple(oid for oid, _ in objects), written)
