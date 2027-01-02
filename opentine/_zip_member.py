"""Reading one member of an untrusted zip in bounded memory.

``zipfile`` inflates a bzip2 or LZMA member without a limit, whatever size the member
declares: a few hundred bytes can become gigabytes. Only stored and deflated members are
read (and Zstandard ones, which hold at most 128 KiB a block, where the caller allows
them), in small pieces, up to the declared size.
"""

from __future__ import annotations

import zipfile

ZSTANDARD = 93  # ``zipfile.ZIP_ZSTANDARD`` from Python 3.14; older versions refuse it
_METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
_PIECE = 64 * 1024


def check_method(info: zipfile.ZipInfo, *, zstandard: bool = False) -> None:
    """Raise ``BadZipFile`` for a member compressed in a way that cannot be bounded."""
    if info.compress_type not in _METHODS and not (zstandard and info.compress_type == ZSTANDARD):
        raise zipfile.BadZipFile(
            f"{info.filename!r} uses compression method {info.compress_type}; only stored and "
            "deflated members are read"
        )


def read_member(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int, *, zstandard: bool = False
) -> bytes:
    """The bytes of *info*: at most *limit*, and never more than it declares."""
    check_method(info, zstandard=zstandard)
    room = min(limit, info.file_size)
    out = bytearray()
    with archive.open(info) as handle:
        while piece := handle.read(min(_PIECE, room - len(out)) or 1):
            out += piece
            if len(out) > room:
                raise zipfile.BadZipFile(f"{info.filename!r} is larger than it declares")
    return bytes(out)


__all__ = ["check_method", "read_member"]
