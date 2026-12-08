from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from opentine._owner_write import write_owner_only


def test_exclusive_refuses_an_existing_file(tmp_path: Path) -> None:
    target = tmp_path / "secret"
    write_owner_only(target, b"one", exclusive=True)
    with pytest.raises(FileExistsError):
        write_owner_only(target, b"two", exclusive=True)
    assert target.read_bytes() == b"one"


def test_overwrite_truncates(tmp_path: Path) -> None:
    target = tmp_path / "bundle"
    target.write_bytes(b"a much longer old body")
    write_owner_only(target, b"new", exclusive=False)
    assert target.read_bytes() == b"new"


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_overwrite_narrows_an_existing_mode(tmp_path: Path) -> None:
    target = tmp_path / "bundle"
    target.write_bytes(b"old")
    target.chmod(0o644)
    write_owner_only(target, b"new", exclusive=False)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_a_new_exclusive_file_is_owner_only_whatever_the_umask(tmp_path: Path) -> None:
    target = tmp_path / "opening"
    old = os.umask(0)
    try:
        write_owner_only(target, b"x", exclusive=True)
    finally:
        os.umask(old)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


@pytest.mark.parametrize("exclusive", [True, False])
@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="needs O_NOFOLLOW")
def test_a_symlink_at_the_target_is_refused(tmp_path: Path, exclusive: bool) -> None:
    victim = tmp_path / "victim"
    victim.write_bytes(b"keep")
    link = tmp_path / "link"
    link.symlink_to(victim)
    with pytest.raises(OSError):
        write_owner_only(link, b"evil", exclusive=exclusive)
    assert victim.read_bytes() == b"keep"


def test_bytes_are_written_verbatim(tmp_path: Path) -> None:
    target = tmp_path / "crlf"
    write_owner_only(target, b"a\nb\r\n\x00", exclusive=True)
    assert target.read_bytes() == b"a\nb\r\n\x00"
