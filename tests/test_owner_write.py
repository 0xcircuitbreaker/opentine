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
