"""0.98: optimizer checkpoint archives are read safely and adapters normalize them."""

from __future__ import annotations

import sqlite3
import tarfile
import zipfile

import pytest

from opentine._evolve_adapters import program_db
from opentine._evolve_archive import ArchiveError, read
from opentine._evolve_db import ProgramDBError, check, db_sha256
from tests.evolve_helpers import ARCHIVES, members, write_tar, write_tree, write_zip

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


@pytest.mark.parametrize("name", sorted(ARCHIVES))
def test_each_fixture_round_trips_through_its_adapter(name, tmp_path):
    db = program_db(name, ARCHIVES[name])
    assert check(db) is db and db["framework"] == name
    statuses = {p["status"] for p in db["programs"]}
    assert statuses == {"accepted", "rejected"}  # every fixture carries a reject
    tree = write_tree(tmp_path / "tree", members(name))  # the same checkpoint unpacked
    assert db_sha256(program_db(name, tree)) == db_sha256(db)


def test_openevolve_maps_parents_islands_generations_and_scores():
    rows = {p["id"]: p for p in program_db("openevolve", ARCHIVES["openevolve"])["programs"]}
    assert rows["p3"]["parents"] == ["p1"] and rows["p3"]["island"] == 0
    assert rows["p2"]["island"] == 1 and rows["p3"]["generation"] == 2
    assert rows["p3"]["scores"]["combined_score"] == "0.72"
    assert rows["p4"]["status"] == "rejected" and rows["p4"]["reason"]


def test_shinka_and_dgm_rejects_carry_the_frameworks_reason():
    shinka = {p["id"]: p for p in program_db("shinka", ARCHIVES["shinka"])["programs"]}
    assert shinka["s2"]["reason"] == "incorrect" and shinka["s4"]["island"] == 1
    dgm = {p["id"]: p for p in program_db("dgm", ARCHIVES["dgm"])["programs"]}
    assert dgm["b2"]["reason"] == "did not compile"
    assert dgm["c3"]["reason"] == "not added to the archive"
    assert dgm["d4"]["parents"] == ["a1"] and dgm["initial"]["parents"] == []


@pytest.mark.parametrize("bad", ["../escape.json", "/abs.json", "a/../../b", "a\\b.json",
                                 "c:/x.json", "a//b"])  # fmt: skip
def test_traversing_member_paths_are_refused(bad, tmp_path):
    with pytest.raises(ArchiveError, match="unsafe member path"):
        read(write_zip(tmp_path / "x.zip", [("ok.json", b"{}"), (bad, b"{}")]))


def test_link_and_device_members_are_refused(tmp_path):
    for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.FIFOTYPE):
        info = tarfile.TarInfo("evil")
        info.type, info.linkname = kind, "/etc/passwd"
        with pytest.raises(ArchiveError, match="not a regular file"):
            read(write_tar(tmp_path / f"{kind!r}.tar", [("a.json", b"{}"), info]))


def test_a_symlink_in_a_checkpoint_directory_is_refused(tmp_path):
    tree = write_tree(tmp_path / "tree", {"a.json": b"{}"})
    try:
        (tree / "link.json").symlink_to(tree / "a.json")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    with pytest.raises(ArchiveError, match="symlink"):
        read(tree)


def test_duplicate_members_are_refused(tmp_path):
    with pytest.raises(ArchiveError, match="appears twice"):
        read(write_tar(tmp_path / "d.tar", [("a.json", b"{}"), ("a.json", b"[]")]))


def _edited(tmp_path, name: str, old: bytes, new: bytes):
    files = members("openevolve")
    files[name] = files[name].replace(old, new)
    return write_tree(tmp_path / "tree", files)


def test_duplicate_json_keys_and_nan_scores_are_refused(tmp_path):
    prog = "checkpoint_12/programs/p1.json"
    dup = _edited(tmp_path / "a", prog, b'"runs_ok": 1', b'"runs_ok": 1, "runs_ok": 2')
    with pytest.raises(ProgramDBError, match="duplicate key"):
        program_db("openevolve", dup)
    nan = _edited(tmp_path / "b", prog, b'"combined_score": 0.4', b'"combined_score": NaN')
    with pytest.raises(ProgramDBError, match="NaN"):
        program_db("openevolve", nan)


def test_a_sqlite_view_posing_as_the_programs_table_is_refused(tmp_path):
    raw = members("shinka")["results/evolution_db.sqlite"]
    path = tmp_path / "evolution_db.sqlite"
    path.write_bytes(raw)
    conn = sqlite3.connect(path)
    conn.execute("ALTER TABLE programs RENAME TO real_programs")
    conn.execute("CREATE VIEW programs AS SELECT * FROM real_programs")
    conn.commit()
    conn.close()
    tree = write_tree(tmp_path / "tree", {"evolution_db.sqlite": path.read_bytes()})
    with pytest.raises(ProgramDBError, match="not one table"):
        program_db("shinka", tree)


def test_an_unknown_adapter_is_refused_without_loading_anything(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", (tmp_path / "cfg").as_posix())
    with pytest.raises(ProgramDBError, match="no lineage plugin named"):
        program_db("not-installed", ARCHIVES["dgm"])


def test_directory_entries_count_against_the_member_cap(tmp_path, monkeypatch):
    from opentine import _evolve_archive

    monkeypatch.setattr(_evolve_archive, "MAX_MEMBERS", 3)
    entries = []
    for index in range(4):
        info = tarfile.TarInfo(f"d{index}")
        info.type = tarfile.DIRTYPE
        entries.append(info)
    with pytest.raises(ArchiveError, match="over 3 members"):
        read(write_tar(tmp_path / "dirs.tar", [("a.json", b"{}"), *entries]))


def test_a_backslash_member_is_refused_where_zipfile_rewrites_separators(tmp_path, monkeypatch):
    # On Windows zipfile turns "a\\b.json" into "a/b.json"; the raw name must be checked.
    monkeypatch.setattr(zipfile.os, "sep", "\\")
    archive = write_zip(tmp_path / "w.zip", [("ok.json", b"{}"), ("a\\b.json", b"{}")])
    with pytest.raises(ArchiveError, match="unsafe member path"):
        read(archive)
