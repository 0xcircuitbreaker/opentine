"""``gc.auto`` (0.99.13, CRIT-1): an inline gc after a command that moved a ref.

Every check counts objects and packs; none depends on time. The threshold is
monkeypatched to 50 so 60 freshly written objects cross it.
"""

from __future__ import annotations

import json

import pytest

from opentine import Run, StepKind, cli
from opentine import schemas as _schemas
from opentine.repository import Repo, _auto_gc
from opentine.repository._autopack import pack_sizes
from opentine.repository._gc import gc_lock
from opentine.repository._gc_tidy import loose_entries


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENTINE_AUTO_PACK", "0")  # only gc.auto may pack here
    monkeypatch.setattr(_auto_gc, "DEFAULT_LOOSE", 50)
    found = Repo.init(tmp_path / "r", compression="zlib")
    run = Run(id="r1", model_info="mock-model", user_prompt="p")
    run.add_step(StepKind.think, {"text": "t"}, {"a": 1})
    found.put_run(run, ref="heads/main")
    for index in range(60):
        found.put("blob", b"loop object %d" % index)
    monkeypatch.chdir(tmp_path / "r")
    return found


def _loose(repo: Repo) -> int:
    return sum(1 for _ in loose_entries(repo.path))


def _tine(capsys, *argv: str) -> tuple[str, str]:
    capsys.readouterr()
    cli.main(list(argv))
    captured = capsys.readouterr()
    return captured.out, captured.err


def test_a_ref_update_over_the_threshold_packs_the_loose_objects(repo, capsys):
    packs = set(pack_sizes(repo.path))
    assert _loose(repo) >= 60
    out, err = _tine(capsys, "branch", "b1", "--json")
    assert set(pack_sizes(repo.path)) - packs, "gc.auto wrote no pack"
    assert _loose(repo) == 0
    line = json.loads(err.strip().splitlines()[-1])
    assert line["schema"] == _auto_gc.SCHEMA
    assert _schemas.validate(line, _auto_gc.SCHEMA)[1] == []
    report = line["auto_gc"]
    assert report["ran"] is True and report["threshold"] == 50 and report["loose"] == 50
    assert report["packed"] >= 60


def test_below_the_threshold_nothing_is_packed(repo, monkeypatch, capsys):
    monkeypatch.setattr(_auto_gc, "DEFAULT_LOOSE", 10_000)
    packs = set(pack_sizes(repo.path))
    _, err = _tine(capsys, "branch", "b1", "--json")
    assert set(pack_sizes(repo.path)) == packs and _loose(repo) >= 60
    assert _auto_gc.SCHEMA not in err


def test_gc_auto_zero_turns_it_off(repo, capsys):
    _tine(capsys, "config", "gc.auto", "0")
    packs = set(pack_sizes(repo.path))
    _, err = _tine(capsys, "branch", "b1", "--json")
    assert set(pack_sizes(repo.path)) == packs and _loose(repo) >= 60
    assert _auto_gc.SCHEMA not in err


def test_the_configured_threshold_wins_over_the_default(repo, capsys):
    _tine(capsys, "config", "gc.auto", "1000")
    assert _auto_gc.threshold(repo.path) == 1000
    _tine(capsys, "branch", "b1")
    assert _loose(repo) >= 60


def test_a_running_gc_is_skipped_not_waited_for(repo, capsys):
    packs = set(pack_sizes(repo.path))
    with gc_lock(repo.path):
        out, err = _tine(capsys, "branch", "b1", "--json")
    assert set(pack_sizes(repo.path)) == packs and _loose(repo) >= 60
    report = json.loads(err.strip().splitlines()[-1])["auto_gc"]
    assert report["ran"] is False and report["skipped"] == "locked"
    assert Repo(repo.path).read_ref("heads/b1") is not None  # the command itself succeeded


def test_a_command_that_moves_no_ref_never_gcs(repo, capsys):
    packs = set(pack_sizes(repo.path))
    _tine(capsys, "branch", "--json")  # lists branches only
    assert set(pack_sizes(repo.path)) == packs and _loose(repo) >= 60


def test_a_plain_version_1_repository_is_never_upgraded(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(_auto_gc, "DEFAULT_LOOSE", 1)
    plain = Repo.init(tmp_path / "p", compression=None)
    run = Run(id="r1", model_info="mock-model", user_prompt="p")
    run.add_step(StepKind.think, {"text": "t"}, {"a": 1})
    plain.put_run(run, ref="heads/main")
    monkeypatch.chdir(tmp_path / "p")
    _, err = _tine(capsys, "branch", "b1", "--json")
    assert json.loads(err.strip().splitlines()[-1])["auto_gc"]["skipped"] == "storage-version"
    assert pack_sizes(plain.path) == {}


@pytest.mark.parametrize("value", ["abc", "1.5", ""])
def test_a_non_integer_gc_auto_is_refused(repo, capsys, value):
    with pytest.raises(SystemExit) as exited:
        cli.main(["config", "gc.auto", value, "--json"])
    assert exited.value.code == 1
    error = json.loads(capsys.readouterr().out.strip().splitlines()[-1])["error"]
    assert error["reason"] == "gc-auto"
    assert "gc.auto" not in json.loads(_tine(capsys, "config", "--json")[0])["config"]


def test_a_negative_gc_auto_turns_it_off(repo, capsys):
    _tine(capsys, "config", "gc.auto", "-1")
    assert _auto_gc.threshold(repo.path) == 0
    packs = set(pack_sizes(repo.path))
    _, err = _tine(capsys, "branch", "b1", "--json")
    assert set(pack_sizes(repo.path)) == packs and _loose(repo) >= 60
    assert _auto_gc.SCHEMA not in err


def test_a_command_that_moved_a_ref_and_then_failed_still_gcs(repo, monkeypatch, capsys):
    from opentine.commands import errors, git_refs

    def fails_after_the_ref_moved(*args, **kwargs):
        errors.fail("the second ref update failed")

    monkeypatch.setattr(git_refs, "say", fails_after_the_ref_moved)
    packs = set(pack_sizes(repo.path))
    capsys.readouterr()
    with pytest.raises(SystemExit) as exited:
        cli.main(["reset", "heads/b1", "heads/main", "--json"])
    assert exited.value.code == 1
    assert set(pack_sizes(repo.path)) - packs, "gc.auto wrote no pack"
    assert _loose(repo) == 0
    line = json.loads(capsys.readouterr().err.strip().splitlines()[-1])
    assert line["schema"] == _auto_gc.SCHEMA and line["auto_gc"]["ran"] is True
