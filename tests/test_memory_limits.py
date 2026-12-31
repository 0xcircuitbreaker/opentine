"""Readers of untrusted files hold memory in proportion to the file, or to a fixed limit."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import tarfile
import tracemalloc

import pytest

from opentine import _evolve_archive, _evolve_tar, _json_shallow, _rewind
from opentine._evolve_archive import ArchiveError

MIB = 1 << 20


def _peak(call) -> int:
    tracemalloc.start()
    try:
        call()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize(
    "text", ['"' + "a" * (4 * MIB) + '"', '"' + '\\"[' * MIB + '"'], ids=["plain", "escapes"]
)
def test_the_nesting_scan_holds_no_state_per_character(text):
    assert _peak(lambda: _json_shallow.nesting(text)) < 6 * MIB  # the one matched string
    assert _json_shallow.nesting(text) == 0


@pytest.mark.parametrize(
    "text, depth",
    [
        ('{"a":["[",{}]}', 3),
        (r'["\\",["\"]"]]', 2),
        ('"unterminated [[[', 0),
        ("[[[", 3),
        ('["a\\\nb[",[]]', 2),
        (r'"\\"[[', 2),
    ],
)
def test_nesting(text, depth):
    assert _json_shallow.nesting(text) == depth


def _tar(headers: bytes = b"", files: dict[str, bytes] | None = None) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for name, data in (files or {"a.json": b"{}"}).items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return headers + out.getvalue()


def _long_header(kind: bytes, size: int) -> bytes:
    info = tarfile.TarInfo("././@LongLink")
    info.type, info.size = kind, size
    return info.tobuf(tarfile.GNU_FORMAT) + b"a" * size + b"\0" * (-size % 512)


@pytest.mark.parametrize(
    "kind", [tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE]
)
@pytest.mark.parametrize("pack", [bytes, gzip.compress, bz2.compress, lzma.compress])
def test_a_long_tar_header_is_refused_before_it_is_read(tmp_path, kind, pack):
    path = tmp_path / "x.tar"
    path.write_bytes(pack(_tar(_long_header(kind, 48 * MIB))))

    def read() -> None:
        with pytest.raises(ArchiveError, match="header is over"):
            _evolve_archive.read(path)

    assert _peak(read) < 40 * MIB  # the spooled 16 MiB and pieces, never the header


def test_many_empty_members_are_not_one_long_header(tmp_path):
    names = [tarfile.TarInfo(f"d{i}") for i in range(3 * MIB // tarfile.BLOCKSIZE)]
    path = tmp_path / "x.tar"
    path.write_bytes(b"".join(info.tobuf() for info in names) + b"\0" * 1024)
    with _evolve_tar.open_tar(path, MIB) as (archive, _capped):
        assert len(list(archive)) == len(names)


@pytest.mark.parametrize("pack", [gzip.compress, bz2.compress, lzma.compress])
def test_a_compressed_tar_is_inflated_only_to_the_limit(tmp_path, monkeypatch, pack):
    monkeypatch.setattr(_evolve_archive, "MAX_BYTES", MIB)
    monkeypatch.setattr(_evolve_tar, "OVERHEAD", MIB)
    path = tmp_path / "x.tar"
    path.write_bytes(pack(_tar() + b"\0" * (64 * MIB)))
    written = []
    real = _evolve_tar._pieces
    monkeypatch.setattr(
        _evolve_tar, "_pieces", lambda p: (written.append(len(x)) or x for x in real(p))
    )
    with pytest.raises(ArchiveError, match="once decompressed"):
        _evolve_archive.read(path)
    assert sum(written) <= 3 * MIB


@pytest.mark.parametrize("pack", [bytes, gzip.compress, bz2.compress, lzma.compress])
def test_an_ordinary_tar_is_read_whatever_compresses_it(tmp_path, pack):
    files = {"a.json": b"{}", "d/" + "n" * 200 + ".json": b"[1]", "big": b"x" * (3 * MIB)}
    path = tmp_path / "x.tar"
    path.write_bytes(pack(_tar(files=files)))
    assert _evolve_archive.read(path) == files


def test_several_xz_streams_are_one_tar(tmp_path):
    raw = _tar()
    path = tmp_path / "x.tar.xz"
    path.write_bytes(lzma.compress(raw[:700]) + b"\0" * 8 + lzma.compress(raw[700:]) + b"\0" * 4)
    assert _evolve_archive.read(path) == {"a.json": b"{}"}
    path.write_bytes(lzma.compress(raw)[:-20])
    with pytest.raises(ArchiveError):
        _evolve_archive.read(path)


def test_a_replayed_edit_may_not_grow_a_file_past_the_limit(monkeypatch):
    monkeypatch.setattr(_rewind, "MAX_CONTENT", 1_000)
    write = _rewind.Event(0, "write", "a" * 100)
    grow = _rewind.Event(1, "edit", [("a", "a" * 10, True)])
    assert len(_rewind.forward("a" * 100, grow)) == 1_000
    assert _rewind.forward("a" * 101, grow) is None
    again = _rewind.Event(2, "edit", [("a", "a" * 10, True)])
    plan = _rewind.plan_file("f", [write, grow, again], 2)
    assert plan.target is None
    # content a run recorded whole may be larger, and edits that do not grow it still apply
    large = "b" * 5_000 + "c"
    assert _rewind.forward(large, _rewind.Event(1, "edit", [("c", "d", False)]))[-1] == "d"
