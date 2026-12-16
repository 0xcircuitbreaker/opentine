"""Crafted inputs for ``gen_tinepack6_frame_vectors.py`` (0.99.15).

HEC1 sections built stream by stream, for the reason codes no writer output
reaches, and HEC1 or plain sections whose zstd frames break the format in the
ways a decoder must refuse (a wrong content checksum, a frame that decodes to
more than it declares). Every one is answered by the Python reader when the
vectors are written; nothing here decides an expectation.
"""

from __future__ import annotations

from opentine._hec import _backend, _container
from opentine._hec._core import STREAMS, Reader, uv

BLOB = b'{"encoding":"raw","schema":1,"type":"blob"}'


def section(fill) -> bytes:
    """A STORED HEC1 section of grammar ``opentine-1``; *fill* writes its streams."""
    streams = {name: bytearray() for name in STREAMS}
    fill(streams)
    return _container.write(streams, b"opentine-1", _backend.STORED, 0)


def _one_blob(s, *, objects=1, total=2, types=1, litlen=2, gap=None, lit=b"hi") -> None:
    s["head"] += uv(objects) + uv(total) + uv(types) + uv(len(BLOB)) + BLOB
    for _ in range(objects):
        s["type"] += uv(0)
        s["nholes"] += uv(0 if gap is None else 1)
        s["litlen"] += uv(litlen)
    if gap is not None:
        s["gap"] += uv(gap)
    s["lit0"] += lit


def hec_sections(budget_over: int) -> dict[str, bytes]:
    """One crafted HEC1 section per reason code the HEC1 manifest does not refuse with."""
    return {
        # more types than objects
        "hec-limit": section(lambda s: _one_blob(s, types=2)),
        # an overlong varint in the head
        "hec-bad-varint": section(lambda s: s["head"].extend(b"\x81\x00")),
        "hec-bad-ref": section(lambda s: _one_blob(s, litlen=1, gap=2)),
        # two 2**53-sized varints that a double cannot tell apart: still bad-ref
        "hec-bad-ref-wide": section(lambda s: _one_blob(s, litlen=2**53, gap=2**53 + 1)),
        "hec-duplicate": section(lambda s: _one_blob(s, objects=2, total=4, lit=b"hihi")),
        "hec-budget": section(lambda s: _one_blob(s, total=budget_over)),
    }


def _frames(hec: bytes) -> tuple[bytes, list[list]]:
    """The container's prefix and its stream frames ``[codec, raw length, data]``."""
    r = Reader(hec, "container")
    r.take(4)
    r.take(r.uv())
    prefix, frames = hec[: r.p], []
    for _ in STREAMS:
        codec, raw = r.take(1)[0], r.uv()
        frames.append([codec, raw, r.take(raw if codec == _backend.STORED else r.uv())])
    return prefix, frames


def _join(prefix: bytes, frames: list[list]) -> bytes:
    out = [prefix]
    for codec, raw, data in frames:
        size = b"" if codec == _backend.STORED else uv(len(data))
        out += [bytes([codec]), uv(raw), size, data]
    return b"".join(out)


def _largest_zstd(frames: list[list]) -> list:
    return max((f for f in frames[1:] if f[0] == _backend.ZSTD), key=lambda f: len(f[2]))


def bad_checksum(hec: bytes) -> bytes:
    """The largest zstd stream, flagged as checksummed, ending with a wrong checksum."""
    prefix, frames = _frames(hec)
    frame = _largest_zstd(frames)
    frame[2] = bytes([frame[2][0] | 0x04]) + frame[2][1:] + b"\xde\xad\xbe\xef"
    return _join(prefix, frames)


def overlong(hec: bytes) -> bytes:
    """The largest zstd stream declaring (in the container and its frame) one byte less."""
    prefix, frames = _frames(hec)
    frame = _largest_zstd(frames)
    data = bytearray(frame[2])
    fhd = data[0]
    single = (fhd >> 5) & 1
    fcs_size = (1 if single else 0, 2, 4, 8)[fhd >> 6]
    at = 1 + (0 if single else 1) + (0, 1, 2, 4)[fhd & 3]
    value = frame[1] - 1 - (256 if fcs_size == 2 else 0)
    assert fcs_size and value >= 0, "the frame must declare its content size"
    data[at : at + fcs_size] = value.to_bytes(fcs_size, "little")
    frame[1], frame[2] = frame[1] - 1, bytes(data)
    return _join(prefix, frames)
