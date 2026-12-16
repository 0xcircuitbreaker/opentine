"""0.99.14 (DOC-1, RSI-4): the documented path from a saved run into a repository.

``tine repo migrate --to-v3`` used to refuse the v4 and v5 files every current
writer produces ("load it with Run.load and put_run it"), and ``tine record
--repo`` read the repository only for its budget ledger, so the run never
reached it.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from opentine import Repo, Run
from opentine._artifact_io import read_artifact_json
from opentine.cli import main
from opentine.commands import common
from opentine.core import StepKind


def _saved(tmp_path: Path, monkeypatch, fmt: str) -> Path:
    monkeypatch.setenv("OPENTINE_FORMAT", fmt)
    run = Run(user_prompt="hello")
    run.add_step(StepKind.model, inputs={"text": "hello"}, outputs={"text": "hi"})
    path = run.save(tmp_path / f"run{fmt}.tine")
    monkeypatch.delenv("OPENTINE_FORMAT")
    return Path(path)


@pytest.mark.parametrize("fmt", ["4", "5"])
def test_migrate_stores_a_v4_or_v5_file_under_the_ref(tmp_path, monkeypatch, capsys, fmt):
    source = _saved(tmp_path, monkeypatch, fmt)
    assert json.loads(source.read_bytes())["kind"] == f"tine-artifact/{fmt}"  # plain in tests
    repo = Repo.init(tmp_path / "repo")
    main(["repo", "migrate", "--to-v3", str(source), "--repo", str(repo.path.parent),
          "--ref", "heads/main"])  # fmt: skip
    out = json.loads(capsys.readouterr().out)
    assert repo.read_ref("heads/main") == out["run_id"]
    assert repo.load_run("heads/main").user_prompt == "hello"
    assert repo.fsck().ok


def test_migrate_refuses_a_tampered_v5_file_with_the_canonical_spelling(
    tmp_path, monkeypatch, capsys
):
    source = _saved(tmp_path, monkeypatch, "5")
    data = read_artifact_json(source)
    data["root"] = "run:sha256:" + "0" * 64
    source.write_text(json.dumps(data))
    repo = Repo.init(tmp_path / "repo")
    with pytest.raises(SystemExit) as exc:
        main(["repo", "migrate", "--to-v3", str(source), "--repo", str(repo.path.parent)])
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "tine repo migrate --to-v3: refusing to migrate a tampered" in err
    assert "migrate-v3" not in err
    assert repo.list_refs() == {} or not repo.list_refs()


def test_record_with_repo_stores_the_run_under_the_ref(tmp_path, monkeypatch, capsys):
    repo = Repo.init(tmp_path / "repo")
    monkeypatch.chdir(tmp_path)
    # A narrow terminal (or a long Windows temp path) must not wrap or crop the oid.
    monkeypatch.setattr(common.console, "width", 40)
    with pytest.raises(SystemExit) as exc:
        main(["record", "--repo", str(repo.path.parent), "--ref", "heads/rec", "--",
              sys.executable, "-c", "pass"])  # fmt: skip
    assert exc.value.code == 0
    assert f"ref=heads/rec run={repo.read_ref('heads/rec')}" in capsys.readouterr().out
    assert repo.load_run("heads/rec").metadata["record"]["exit_code"] == 0


def test_record_refuses_a_missing_repo_before_running_the_program(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    marker = tmp_path / "ran"
    with pytest.raises(SystemExit) as exc:
        main(["record", "--repo", str(tmp_path / "absent"), "--", sys.executable, "-c",
              f"open({str(marker)!r}, 'w').close()"])  # fmt: skip
    assert exc.value.code == 1
    assert not marker.exists()


def test_record_with_repo_and_no_ref_moves_no_ref(tmp_path, monkeypatch):
    """`--repo` alone names the ledger's repository; it must not replace heads/main."""
    repo = Repo.init(tmp_path / "repo")
    head = repo.put_run(Run(user_prompt="migrated"), ref="heads/main").run_id
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exc:
        main(["record", "--repo", str(repo.path.parent), "--", sys.executable, "-c",
              "import sys; sys.exit(3)"])  # fmt: skip
    assert exc.value.code == 3
    assert repo.list_refs() == {"heads/main": head}
    assert repo.load_run("heads/main").user_prompt == "migrated"


def test_record_json_names_the_repository_run(tmp_path, monkeypatch, capsys):
    repo = Repo.init(tmp_path / "repo")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit):
        main(["record", "--repo", str(repo.path.parent), "--ref", "heads/rec", "--json", "--",
              sys.executable, "-c", "pass"])  # fmt: skip
    body = json.loads(capsys.readouterr().out)
    assert body["repo"] == {"path": str(repo.path), "ref": "heads/rec",
                            "run": repo.read_ref("heads/rec")}  # fmt: skip
    capsys.readouterr()
    with pytest.raises(SystemExit):
        main(["record", "--save", "x.tine", "--json", "--", sys.executable, "-c", "pass"])
    assert "repo" not in json.loads(capsys.readouterr().out)
