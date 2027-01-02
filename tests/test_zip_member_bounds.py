"""Zip members are read in bounded memory: by method, in pieces, up to the declared size."""

from __future__ import annotations

import io
import struct
import subprocess
import sys
import zipfile
import zlib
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


def _patched(tmp_path: Path, kind: str) -> Path:
    """A zip whose one member is damaged, encrypted or of a kind Python does not read."""
    path = tmp_path / f"{kind}.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("kit/a.txt", b"some text " * 50)
    data = bytearray(path.read_bytes())
    central = data.index(b"PK\x01\x02")
    if kind == "stream":
        data[40:60] = b"\xff" * 20
    elif kind == "encrypted":
        data[6] |= 1
        data[central + 8] |= 1
    elif kind == "method":
        data[8] = data[central + 10] = 97
    elif kind == "patched":
        data[6] |= 0x20
        data[central + 8] |= 0x20
    path.write_bytes(bytes(data))
    return path


@pytest.mark.parametrize("kind", ["stream", "encrypted", "method", "patched"])
def test_an_unreadable_zip_member_is_a_clear_refusal(tmp_path, kind):
    from opentine._audit_kit_guard import unpack
    from opentine._evolve_archive import ArchiveError, read

    path = _patched(tmp_path, kind)
    with pytest.raises(ArchiveError):
        read(path)
    room = tmp_path / "room"
    room.mkdir()
    with pytest.raises(ValueError):
        unpack(path, room)


def _zstd_zip(path: Path, frame: bytes, size: int, crc: int = 0) -> Path:
    """A zip with one Zstandard member, *frame*, that declares *size* bytes."""
    name = b"header.json"
    rest = struct.pack("<3H3L2H", 93, 0, 0, crc, len(frame), size, len(name), 0)
    local = struct.pack("<4s2H", b"PK\3\4", 63, 0) + rest + name + frame
    entry = struct.pack("<4s3H", b"PK\1\2", 63, 63, 0) + rest + bytes(14) + name
    end = struct.pack("<4s4H2LH", b"PK\5\6", 0, 0, 1, 1, len(entry), len(local), 0)
    path.write_bytes(local + entry + end)
    return path


def _repeats(blocks: int) -> bytes:
    """A Zstandard frame of *blocks* blocks: 4 bytes each, 128 KiB of zeros once read."""
    header = (128 << 10) << 3 | 2
    block = header.to_bytes(3, "little") + b"\0"
    return (
        b"\x28\xb5\x2f\xfd\0\x38"
        + block * (blocks - 1)
        + (header | 1).to_bytes(3, "little")
        + b"\0"
    )


needs_zstd = pytest.mark.skipif(sys.version_info < (3, 14), reason="Zstandard needs Python 3.14")
READ = """
import resource, sys
from opentine._inspect_log import InspectLogError, read_log
before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
try:
    read_log(sys.argv[1])
except InspectLogError as exc:
    print(exc)
grown = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before
print(grown // (1024 if sys.platform == "linux" else 1024 * 1024))
"""


@needs_zstd
@pytest.mark.skipif(sys.platform == "win32", reason="getrusage is POSIX")
def test_a_zstandard_member_of_many_repeats_takes_little_memory(tmp_path):
    # 2,000 blocks are 8 KB that hold 250 MiB: enough to show, and no strain on the machine.
    path = _zstd_zip(tmp_path / "a.eval", _repeats(2_000), size=1_000_000)
    done = subprocess.run([sys.executable, "-c", READ, str(path)], capture_output=True, text=True,
                          cwd=Path(__file__).resolve().parents[1], check=True)  # fmt: skip
    said, grown = done.stdout.splitlines()
    assert "larger than it declares" in said and int(grown) < 40


@needs_zstd
def test_a_zstandard_member_is_read_whole_and_checked(tmp_path):
    from compression import zstd

    body = b'{"eval": {"task": "t"}, "pad": "' + " ".join(map(str, range(60_000))).encode() + b'"}'
    frame, crc = zstd.compress(body), zlib.crc32(body)
    good = _zstd_zip(tmp_path / "good.eval", frame, len(body), crc)
    assert _inspect_log.read_log(good)
    wide = _repeats(1)[:5] + bytes([17 << 3]) + _repeats(1)[6:]  # asks for 128 MiB of history
    for said, held, size, check in (
        ("Bad CRC-32", frame, len(body), crc ^ 1),
        ("ends before", frame[:-20], len(body), crc),
        ("larger than it declares", frame, len(body) - 1, crc),
        ("unreadable member", b"not zstandard", 20, crc),
        ("unreadable member .*memory", wide, 4_000, 0),
    ):
        with pytest.raises(_inspect_log.InspectLogError, match=said):
            _inspect_log.read_log(_zstd_zip(tmp_path / "bad.eval", held, size, check))


@needs_zstd
def test_a_zstandard_member_whose_two_headers_disagree_is_refused(tmp_path):
    path = _zstd_zip(tmp_path / "a.eval", _repeats(1), size=4_000)
    data = bytearray(path.read_bytes())
    assert data[:4] == b"PK\3\4" and data[8:10] == (93).to_bytes(2, "little")
    for at, value in ((8, 0), (6, data[6] | 1)):  # another method; encrypted
        held = bytearray(data)
        held[at] = value
        path.write_bytes(held)
        with pytest.raises(_inspect_log.InspectLogError, match="headers disagree"):
            _inspect_log.read_log(path)


@pytest.mark.skipif(sys.version_info >= (3, 14), reason="read from Python 3.14")
def test_a_zstandard_member_is_refused_before_python_3_14(tmp_path):
    path = _zstd_zip(tmp_path / "a.eval", _repeats(1), size=4_000)
    with pytest.raises(_inspect_log.InspectLogError, match="Python 3.14"):
        _inspect_log.read_log(path)
