"""0.98 acceptance, end to end in one repository: every built-in adapter (openevolve,
shinka, dgm, gepa, dspy) imports its committed fixture to variant and selection records
with its rejects, signs a checkpoint, resumes from it unchanged, and refuses an edited
score; the families do not cross, and an unallowed plugin is refused."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from opentine._lineage import read_folder
from opentine._lineage_selection import opened
from tests.evolve_helpers import ARCHIVES, lineage, world, write_tree
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.test_097_sandbox_violations import _run
from tests.test_098_evolve_resume import _score_edit
from tests.test_098_lineage_import import DIRS, SCORE
from tests.test_098_lineage_import import FIX as RUN_DIRS

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

AT = "2027-05-01T10:00:00Z"
KEY = ("--key", "runner.key", "--at", AT)


def _codes(body: dict) -> set[str]:
    return {f["code"] for f in body.get("findings", [])}


def _selections(folder: Path) -> list[dict]:
    return [row["claim"] for row in opened(read_folder(folder))]


def _edit_run_dir(path: Path, adapter: str) -> None:
    name, needle = SCORE[adapter]
    raw = (path / name).read_bytes()
    (path / name).write_bytes(raw.replace(needle.encode(), needle.replace("5", "9", 1).encode(), 1))


def test_every_adapter_round_trips_and_refuses_an_edited_score(
    tmp_path,
    monkeypatch,
    capsys,
    isolated_trust_config,  # noqa: F811
):
    from opentine.repository import Repo

    world(tmp_path, monkeypatch)
    run = _run(Repo.open(tmp_path / "r"), "opt-run")
    folder = tmp_path / "r" / ".tine" / "lineage"
    for name, archive in sorted(ARCHIVES.items()):
        code, imp = lineage(capsys, "import", name, archive, "--run", run, *KEY)
        assert code == 0 and imp["variants"] and imp["rejected"] >= 1, imp
        code, snap = lineage(capsys, "snapshot", name, archive, "--run", run, *KEY)
        assert code == 0 and snap["signer"], snap
        code, ok = lineage(capsys, "resume-check", name, archive, "--run", run)
        assert code == 0 and ok["ok"], ok
        edited = write_tree(tmp_path / f"edited-{name}", _score_edit(tmp_path, name))
        code, bad = lineage(capsys, "resume-check", name, edited, "--run", run)
        assert code == 1 and "resume.score-altered" in _codes(bad), bad
    for adapter, sub in sorted(DIRS.items()):
        src = shutil.copytree(RUN_DIRS / sub, tmp_path / sub)
        run = _run(Repo.open(tmp_path / "r"), f"opt-{adapter}")  # one adapter per run
        code, imp = lineage(capsys, "import", adapter, src, "--run", run, *KEY)
        assert code == 0 and imp["experimental"] and imp["rejected"] >= 1, imp
        code, ck = lineage(capsys, "checkpoint", adapter, src, "--run", run, *KEY)
        assert code == 0 and ck["ok"], ck
        code, ok = lineage(capsys, "resume-check", adapter, src, "--run", run)
        assert code == 0 and ok["ok"], ok
        _edit_run_dir(src, adapter)
        code, bad = lineage(capsys, "resume-check", adapter, src, "--run", run)
        assert code == 1 and not bad["ok"] and _codes(bad), bad
    selections = _selections(folder)
    assert len(selections) >= 5
    rejected = [c for s in selections for c in s["candidates"] if c["verdict"] == "rejected"]
    assert rejected and all(c["reason"] for c in rejected)


@pytest.mark.parametrize(
    ("verb", "name", "extra"),
    [
        ("checkpoint", "dgm", ()),
        ("snapshot", "gepa", ()),
        ("resume-check", "shinka", ("--signer", "ab")),
    ],
)
def test_the_families_do_not_cross(tmp_path, monkeypatch, capsys, verb, name, extra):
    world(tmp_path, monkeypatch)
    keyed = () if verb == "resume-check" else KEY
    code, _ = lineage(capsys, verb, name, ARCHIVES["dgm"], "--run", "R", *keyed, *extra)
    assert code == 2


def test_an_unallowed_adapter_is_refused(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    code, _ = lineage(capsys, "import", "not-allowed", ARCHIVES["dgm"], "--run", "R", *KEY)
    assert code != 0
