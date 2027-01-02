"""Zip members are read in bounded memory: by method, in pieces, up to the declared size."""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

import pytest

from opentine import _audit_kit_guard, _evolve_archive, _inspect_log

MIB = 1 << 20


def _zip(path: Path, name: str, method: int, declared: int | None = None) -> Path:
    body = b'{"eval": {"task": "t"}, "pad": "' + b"x" * 5_000 + b'"}'
    with zipfile.ZipFile(path, "w", method) as archive:
        archive.writestr(name, body if declared is None else bytes(8 * MIB))
    if declared is not None:  # the directory entry understates the size
        data = bytearray(path.read_bytes())
        entry = data.rfind(b"PK\x01\x02")
        data[entry + 24 : entry + 28] = struct.pack("<I", declared)
        path.write_bytes(data)
    return path


def _kit(path: Path):
    room = path.with_suffix(".room")
    room.mkdir()
    return _audit_kit_guard.unpack(path, room)


READERS = {
    "lineage": ("a/x.json", _evolve_archive.read),
    "inspect": ("header.json", _inspect_log.read_log),
    "kit": ("kit/x", _kit),
}


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_methods_that_inflate_without_a_limit_are_refused(tmp_path, reader, method):
    name, read = READERS[reader]
    with pytest.raises((ValueError, zipfile.BadZipFile), match="compression method"):
        read(_zip(tmp_path / "a.zip", name, method))


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_ordinary_members_are_read(tmp_path, reader, method):
    name, read = READERS[reader]
    assert read(_zip(tmp_path / "a.zip", name, method))


@pytest.mark.parametrize("reader", ["lineage", "inspect"])
def test_a_member_is_read_in_pieces_up_to_its_declared_size(tmp_path, reader, monkeypatch):
    name, read = READERS[reader]
    path = _zip(tmp_path / "a.zip", name, zipfile.ZIP_DEFLATED, declared=10)
    asked: list[int] = []
    real = zipfile.ZipExtFile.read

    def counted(self, n=-1):
        asked.append(n)
        return real(self, n)

    monkeypatch.setattr(zipfile.ZipExtFile, "read", counted)
    with pytest.raises(ValueError):
        read(path)
    assert asked and max(asked) <= 64 * 1024 and min(asked) > 0


def test_a_large_member_comes_back_whole():
    from opentine._zip_member import read_member

    body = bytes(range(256)) * 1_000
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("x", body)
        archive.writestr("empty", b"")
    with zipfile.ZipFile(buffer) as archive:
        big, empty = archive.infolist()
        assert read_member(archive, big, MIB) == body
        assert read_member(archive, empty, MIB) == b""
        with pytest.raises(zipfile.BadZipFile, match="larger"):
            read_member(archive, big, 1_000)
