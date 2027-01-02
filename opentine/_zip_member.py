"""Reading one member of an untrusted zip in bounded memory.

``zipfile`` inflates a bzip2 or LZMA member without a limit, whatever size the member
declares: a few hundred bytes can become gigabytes. Only stored and deflated members are
read, in small pieces, up to the declared size. Where the caller allows Zstandard, this
module inflates it itself: ``zipfile`` takes 64 KiB of it at once, which can hold 2 GiB.
"""

from __future__ import annotations

import copy
import zipfile
import zlib
from importlib import import_module

ZSTANDARD = 93  # ``zipfile.ZIP_ZSTANDARD`` from Python 3.14; older versions refuse it
_METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
_PIECE = 64 * 1024
_WINDOW_LOG = 26  # a Zstandard frame may ask for a history of at most 64 MiB


def check_method(info: zipfile.ZipInfo, *, zstandard: bool = False) -> None:
    """Raise ``BadZipFile`` for a member compressed in a way that cannot be bounded."""
    if info.compress_type not in _METHODS and not (zstandard and info.compress_type == ZSTANDARD):
        raise zipfile.BadZipFile(
            f"{info.filename!r} uses compression method {info.compress_type}; only stored and "
            "deflated members are read"
        )


def _zstandard(archive: zipfile.ZipFile, info: zipfile.ZipInfo, room: int) -> bytes:
    """The one Zstandard frame of *info*, never more than a byte past *room*."""
    try:
        zstd = import_module("compression.zstd")
    except ImportError:
        raise NotImplementedError("Zstandard members need Python 3.14 or newer") from None
    packed = copy.copy(info)  # the same member, read as the compressed bytes it stores
    packed.compress_type, packed.file_size = zipfile.ZIP_STORED, info.compress_size
    del packed.CRC  # of the content, not of these bytes
    limits = {zstd.DecompressionParameter.window_log_max: _WINDOW_LOG}
    decoder, out = zstd.ZstdDecompressor(options=limits), bytearray()
    with archive.open(packed) as handle:
        while not decoder.eof:
            piece = handle.read(_PIECE) if decoder.needs_input else b""
            if not piece and decoder.needs_input:
                raise zipfile.BadZipFile(f"{info.filename!r} ends before its Zstandard frame does")
            try:
                out += decoder.decompress(piece, max_length=room + 1 - len(out))
            except zstd.ZstdError as exc:
                raise zipfile.BadZipFile(f"{info.filename!r}: {exc}") from None
            if len(out) > room:
                raise zipfile.BadZipFile(f"{info.filename!r} is larger than it declares")
    if zlib.crc32(out) != info.CRC:
        raise zipfile.BadZipFile(f"Bad CRC-32 for file {info.filename!r}")
    return bytes(out)


def read_member(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int, *, zstandard: bool = False
) -> bytes:
    """The bytes of *info*: at most *limit*, and never more than it declares."""
    check_method(info, zstandard=zstandard)
    room = min(limit, info.file_size)
    if info.compress_type == ZSTANDARD:
        return _zstandard(archive, info, room)
    out = bytearray()
    with archive.open(info) as handle:
        while piece := handle.read(min(_PIECE, room - len(out)) or 1):
            out += piece
            if len(out) > room:
                raise zipfile.BadZipFile(f"{info.filename!r} is larger than it declares")
    return bytes(out)


__all__ = ["check_method", "read_member"]
