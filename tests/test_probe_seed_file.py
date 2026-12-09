"""The probe seed file is owner-only at rest (CodeQL py/clear-text-storage).

The seed opens the sealed probe positions, so a candidate or loop that could read
it would know which items are probes. ``probe-add --secret`` writes it create-
exclusive, mode 0600, never through a link; ``probe-reveal`` refuses a seed file
group or others can read, and a link.
"""

from __future__ import annotations

import os
import stat

import pytest

from opentine import _private_file as pf

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX modes")


@posix
def test_the_seed_file_is_owner_only(tmp_path):
    path = tmp_path / "seed.json"
    pf.write_new(path, b"{}\n")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert pf.read_owner_only(path) == b"{}\n"


def test_an_existing_seed_file_is_not_overwritten(tmp_path):
    path = tmp_path / "seed.json"
    path.write_bytes(b"old")
    with pytest.raises(pf.PrivateFileError, match="exists"):
        pf.write_new(path, b"new")
    assert path.read_bytes() == b"old"


@posix
def test_a_planted_link_is_neither_followed_nor_replaced(tmp_path):
    target = tmp_path / "loop-readable.json"
    target.write_bytes(b"")
    link = tmp_path / "seed.json"
    link.symlink_to(target)
    with pytest.raises(pf.PrivateFileError):
        pf.write_new(link, b"seed")
    assert target.read_bytes() == b"" and link.is_symlink()
    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "nowhere.json")
    with pytest.raises(pf.PrivateFileError):
        pf.write_new(dangling, b"seed")
    assert not (tmp_path / "nowhere.json").exists()


@posix
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644])
def test_reveal_refuses_a_seed_others_can_read(tmp_path, mode):
    path = tmp_path / "seed.json"
    pf.write_new(path, b"{}")
    os.chmod(path, mode)
    with pytest.raises(pf.PrivateFileError, match="readable by"):
        pf.read_owner_only(path)


@posix
def test_reveal_refuses_a_linked_seed(tmp_path):
    real = tmp_path / "real.json"
    pf.write_new(real, b"{}")
    link = tmp_path / "seed.json"
    link.symlink_to(real)
    with pytest.raises(pf.PrivateFileError, match="link"):
        pf.read_owner_only(link)
