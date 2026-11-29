"""0.98 review: checkpoint snapshots are bound to their run, and re-imports add nothing."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.evolve_helpers import ARCHIVES, AT, RUN, lineage, tine, world
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

OTHER = "run:sha256:" + "cd" * 32


def _signed(capsys, verb, name, run=RUN, at=AT):
    return lineage(capsys, verb, name, ARCHIVES[name], "--run", run, "--key", "runner.key",
                   "--at", at)  # fmt: skip


def test_resume_check_refuses_a_snapshot_signed_for_another_run(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    assert _signed(capsys, "snapshot", "openevolve", run=OTHER)[0] == 0
    code, body = lineage(capsys, "resume-check", "openevolve", ARCHIVES["openevolve"],
                         "--run", RUN)  # fmt: skip
    assert code == 1 and "resume.snapshot-missing" in {f["code"] for f in body["findings"]}
    code, body = lineage(capsys, "resume-check", "openevolve", ARCHIVES["openevolve"],
                         "--run", OTHER)  # fmt: skip
    assert code == 0 and body["ok"]


def test_resume_check_needs_the_run(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    assert _signed(capsys, "snapshot", "openevolve")[0] == 0
    argv = ("lineage", "resume-check", str(ARCHIVES["openevolve"]), "--from", "openevolve")
    code, _ = tine(capsys, *argv, "--repo", "r", "--json")
    assert code != 0


def test_import_refuses_a_checkpoint_another_run_signed(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    assert _signed(capsys, "snapshot", "openevolve", run=OTHER)[0] == 0
    code, _ = _signed(capsys, "import", "openevolve")
    assert code != 0
    assert not (Path("r") / ".tine" / "lineage" / "variants").exists()


def test_reimport_at_another_time_adds_no_records(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    assert _signed(capsys, "import", "dgm")[0] == 0
    folder = Path("r") / ".tine" / "lineage"
    before = sorted(p.as_posix() for p in folder.rglob("*.json"))
    code, _ = _signed(capsys, "import", "dgm", at="2027-05-02T10:00:00Z")
    assert sorted(p.as_posix() for p in folder.rglob("*.json")) == before, code


def test_two_runs_with_the_same_db_each_get_their_snapshot(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    assert _signed(capsys, "snapshot", "shinka", run=OTHER)[0] == 0
    assert _signed(capsys, "snapshot", "shinka")[0] == 0
    for run in (RUN, OTHER):
        code, body = lineage(capsys, "resume-check", "shinka", ARCHIVES["shinka"], "--run", run)
        assert code == 0 and body["ok"], body


def test_snapshot_does_not_report_a_planted_record_as_signed(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    code, first = _signed(capsys, "snapshot", "dgm")
    assert code == 0
    record = Path(first["record"])
    record.write_bytes(b"{}\n")
    code, body = _signed(capsys, "snapshot", "dgm")
    assert code != 0 or Path(body["record"]).read_bytes() != b"{}\n"
