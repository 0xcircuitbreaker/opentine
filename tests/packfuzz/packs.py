"""One generator per pack format; each rewrites the lengths and the checksum."""

from __future__ import annotations

import base64
import hashlib
import random
import zlib
from typing import NamedTuple

from opentine import _codec, _codec_long
from opentine.kernel import KernelError, canonical_json
from opentine.repository import _pack4, _pack5, _pack6
from opentine.repository._packs import oid_of
from opentine.repository.pack import MAGIC
from tests.packfuzz import hec
from tests.packfuzz.values import change_bytes, change_json, cut, objects

_uv = _codec._uvarint


class Pack(NamedTuple):
    format: str
    data: bytes
    #: Whether compressed bytes were changed. libzstd reads a few frames that break the
    #: format and the TypeScript decoder refuses them (``ts/verifier/src/zstd.ts``).
    damaged: bool


class Rng(random.Random):
    damaged = False

    def damage(self, data: bytes) -> bytes:
        """One edit to compressed bytes."""
        self.damaged = True
        return change_bytes(self, data)


_CODECS = {0: "raw", 1: "zlib", 2: "zstd", 4: "xz"}


def _seal(magic: bytes, payload: bytes) -> bytes:
    return magic + hashlib.sha256(payload).digest() + payload


def _with_header(magic: bytes, header: bytes, rest: bytes) -> bytes:
    return _seal(magic, _uv(len(header)) + header + rest)


def v3(rng: Rng) -> bytes:
    rows = [
        {"data": base64.b64encode(raw if rng.random() < 0.95 else change_bytes(rng, raw)).decode(),
         "id": oid} for oid, raw in objects(rng)]  # fmt: skip
    if rows and rng.random() < 0.2:
        row = rng.choice(rows)
        d = row["data"]
        row["data"] = rng.choice([d.rstrip("="), d + "=", d + "\n", d[:-1] + "B", "=" + d,
                                  d.replace("+", "-"), d[:4] + "====" + d[4:], d + "===="])  # fmt: skip
    body = canonical_json({"objects": rows, "shallow": [], "version": 1})
    if rng.random() < 0.5:
        body = change_json(rng, body)
    if rng.random() < 0.1:
        body = change_bytes(rng, body)
    packed, roll = zlib.compress(body, rng.choice([0, 1, 9])), rng.random()
    if roll < 0.1:
        packed = rng.damage(packed)
    elif roll < 0.15:
        packed += b"x"
    elif roll < 0.2:
        packed = packed[: -rng.randint(1, 5)]
    return MAGIC + hashlib.sha256(body).digest() + packed


def _wrapped(rng: Rng, body: bytes) -> bytes:
    """A TINEZ1 body whose codec, size or frame may be wrong."""
    codec = rng.choice([0, 1, 2, 2, 1, 4, 3, 5])
    frame = (
        _codec.compress_frame(body, _CODECS[codec]) if _CODECS.get(codec, "raw") != "raw" else body
    )
    if rng.random() < 0.2:
        frame = rng.damage(frame)
    if rng.random() < 0.1:
        frame += b"\0"
    odd = rng.choice([_uv(len(body) + 1), b"\x80\x00", b"\xff" * 12])
    size = _uv(len(body)) if rng.random() < 0.9 else odd
    return _codec.MAGIC + bytes([codec]) + size + frame


def v4(rng: Rng) -> bytes:
    rows = objects(rng)
    if rows and rng.random() < 0.15:
        at = rng.randrange(len(rows))
        oid, raw = rows[at][0], change_bytes(rng, rows[at][1])
        try:
            oid = oid_of(raw)
        except (KernelError, ValueError):
            pass
        rows[at] = (oid, raw)
        rows.sort()
    body = b"".join(raw for _, raw in rows)
    shallow = [] if rng.random() < 0.5 else ["event:sha256:" + "a" * 64]
    header = canonical_json({"codec": rng.choice(["zlib", "zstd"]), "shallow": shallow,
                             "objects": [[oid, len(raw)] for oid, raw in rows], "version": 1})  # fmt: skip
    if rng.random() < 0.5:
        header = change_json(rng, header)
    if rng.random() < 0.05:
        header = change_bytes(rng, header)
    odd = rng.random() < 0.6
    stored = _wrapped(rng, body) if odd else _codec.wrap(body, "zstd", force=True)
    return _with_header(_pack4.MAGIC4, header, stored)


def _blocks(rng: Rng, blocks: list[bytes]) -> tuple[bytes, list[list[int]]]:
    """The long-mode stream of *blocks* and its size table, one of them perhaps wrong."""
    frames = _codec_long.compress_blocks(blocks, level=rng.choice([1, 9]))
    sizes = [[len(f), len(b)] for f, b in zip(frames, blocks, strict=True)]
    stream, roll = b"".join(frames), rng.random()
    if len(sizes) > 1 and roll < 0.15:  # the same bytes, cut elsewhere
        at = rng.randrange(len(sizes) - 1)
        step = min(rng.choice([1, 2, 3, 5]), sizes[at + 1][0])
        sizes[at][0] += step
        sizes[at + 1][0] -= step
    elif roll < 0.25:
        sizes.insert(rng.randint(0, len(sizes)), [0, 0])
    elif roll < 0.3:
        stream = rng.damage(stream)[: len(stream)].ljust(len(stream), b"\0")
    elif len(sizes) > 1 and roll < 0.33:
        sizes[-1][1] += rng.choice([1, -1])
    return stream, sizes


def v5(rng: Rng) -> bytes:
    entries, body = [], b""
    for _, stored, encoding, raw in _pack5.stored_forms(objects(rng), slim=rng.random() < 0.8):
        if rng.random() < 0.08:
            stored = change_bytes(rng, stored)
        if rng.random() < 0.04:
            encoding = rng.choice([0, 1, 2, 3, 4])
        entries.append([encoding, len(stored), len(raw)])
        body += stored
    manifest = canonical_json({"objects": entries, "shallow": []})
    if rng.random() < 0.25:
        manifest = change_json(rng, manifest)
    stream, sizes = _blocks(rng, [manifest, *cut(rng, body, rng.randint(0, 3))])
    header = canonical_json({"blocks": sizes, "version": 1, "window_log": 27})
    if rng.random() < 0.25:
        header = change_json(rng, header)
    return _with_header(_pack5.MAGIC5, header, stream)


def framed_v6(body: bytes) -> bytes:
    """A correct TINEPACK6 around one HEC1 body."""
    return _pack6.frame(body, [], [])


def _v6(rng: Rng, body: bytes, plain: list[bytes]) -> bytes:
    stream, sizes = b"", []
    if plain:
        manifest = canonical_json({"objects": [len(raw) for raw in plain]})
        if rng.random() < 0.2:
            manifest = change_json(rng, manifest)
        stream, sizes = _blocks(rng, [manifest, *cut(rng, b"".join(plain), rng.randint(0, 2))])
    header = canonical_json({"grammar": "opentine-1", "hec": "HEC1", "hec_bytes": len(body),
                             "plain_blocks": sizes, "shallow": [], "version": 1})  # fmt: skip
    if rng.random() < 0.12:
        header = change_json(rng, header)
    return _with_header(_pack6.MAGIC6, header, body + stream)


def v6(rng: Rng) -> bytes:
    plain = [raw for _, raw in objects(rng)] if rng.random() < 0.4 else []
    return _v6(rng, hec.generate(rng), plain)


def v6_expanding(rng: Rng) -> bytes:
    return _v6(rng, hec.expanding(rng), [])


#: ``(format, generator)``; TINEPACK6 comes up more often than the others.
GENERATORS = (("v3", v3), ("v4", v4), ("v5", v5), ("v6", v6), ("v6", v6))
EXPANDING_EVERY = 100


def generate(seed: int, index: int) -> Pack:
    """Pack *index* of the sequence *seed*: the same bytes whatever ran before it."""
    rng = Rng(f"{seed}:{index}")
    if index % EXPANDING_EVERY == EXPANDING_EVERY - 1:
        return Pack("v6-expanding", v6_expanding(rng), rng.damaged)
    name, make = rng.choice(GENERATORS)
    data = make(rng)
    return Pack(name, data, rng.damaged)
