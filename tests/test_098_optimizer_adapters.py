"""0.98: the gepa and dspy adapters read committed fixture run directories only."""

from __future__ import annotations

import json
import os
import pickle
import shutil
from pathlib import Path

import pytest

from opentine import _optimizer_adapters as oa
from opentine import _optimizer_dspy, _optimizer_gepa, plugins

FIX = Path(__file__).parent / "fixtures" / "optimizers"


def _copy(tmp_path: Path, name: str) -> Path:
    return Path(shutil.copytree(FIX / name, tmp_path / name))


def _edit_json(path: Path, change) -> None:
    data = json.loads(path.read_bytes())
    change(data)
    path.write_bytes((json.dumps(data, indent=2) + "\n").encode("utf-8"))


@pytest.fixture
def no_pickle(monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError("a pickle was loaded")

    monkeypatch.setattr(pickle, "load", refuse)
    monkeypatch.setattr(pickle, "loads", refuse)


def test_gepa_fixture_maps_pool_parents_merges_and_unrecorded_rejects(no_pickle):
    shape = oa.checked(_optimizer_gepa.from_files(FIX / "gepa"), "gepa")
    rows = {r["id"]: r for r in shape["candidates"]}
    assert [r["id"] for r in shape["candidates"]] == ["0", "1", "2", "3"]
    assert (rows["0"]["parents"], rows["1"]["parents"], rows["3"]["parents"]) == (
        [],
        ["0"],
        ["1", "2"],
    )
    assert rows["1"]["scores"] == {"subsample_score": "1.75", "parent_subsample_score": "1.00",
                                   "subsample_score_gain": "0.75"}  # fmt: skip
    assert rows["3"]["scores"] == {"subsample_score": "2.25"}
    assert len(shape["unrecorded_rejects"]) == 2 and shape["rejected"] == {}
    assert shape["source_run_id"].startswith("seed:") and shape["stage"]["comparator"] == ">"


def test_gepa_pickle_alone_is_refused_and_never_loaded(tmp_path, no_pickle):
    run = tmp_path / "run"
    run.mkdir()
    (run / "gepa_state.bin").write_bytes(pickle.dumps({"program_candidates": []}))
    with pytest.raises(oa.AdapterError, match="never loaded"):
        _optimizer_gepa.from_files(run)


def test_gepa_program_without_a_log_entry_is_refused(tmp_path):
    run = _copy(tmp_path, "gepa")
    _edit_json(run / "run_log.json", lambda log: log.pop(2))
    with pytest.raises(oa.AdapterError, match="program 2 has no run_log.json entry"):
        _optimizer_gepa.from_files(run)


def test_gepa_entry_naming_a_later_parent_is_refused(tmp_path):
    run = _copy(tmp_path, "gepa")
    _edit_json(run / "run_log.json", lambda log: log[0].update(selected_program_candidate=3))
    with pytest.raises(oa.AdapterError, match="names no earlier program"):
        _optimizer_gepa.from_files(run)


def test_gepa_duplicate_json_keys_are_refused(tmp_path):
    run = _copy(tmp_path, "gepa")
    (run / "candidates.json").write_bytes(b'[{"p": "a", "p": "b"}]\n')
    with pytest.raises(oa.AdapterError, match="not JSON"):
        _optimizer_gepa.from_files(run)


def test_dspy_mipro_accepts_the_best_full_eval_and_rejects_the_rest():
    shape = oa.checked(_optimizer_dspy.from_files(FIX / "dspy-mipro"), "dspy")
    assert shape["framework_version"] == "3.5.0"
    assert [r["id"] for r in shape["candidates"]] == ["1", "2", "3", "4", "5"]
    assert all(r["parents"] == ["1"] for r in shape["candidates"][1:])
    assert set(shape["rejected"]) == {"1", "2", "3", "4"}
    assert "below trial 5's 58.5" in shape["rejected"]["1"]
    assert shape["rejected"]["2"] == "minibatch only: never fully evaluated"
    assert shape["stage"] == {"name": "full_eval", "metric": "full_eval_score",
                              "comparator": ">=", "threshold": "58.5"}  # fmt: skip
    by_id = {r["id"]: r["content"] for r in shape["candidates"]}
    assert by_id["3"] == by_id["5"]  # one program, minibatch then full evaluation


def test_dspy_program_path_outside_evaluated_programs_is_refused(tmp_path):
    run = _copy(tmp_path, "dspy-mipro")
    _edit_json(run / "trial_logs.json",
               lambda t: t["2"].update(mb_program_path="../../secrets/key.pem"))  # fmt: skip
    with pytest.raises(oa.AdapterError, match="not an evaluated_programs file"):
        _optimizer_dspy.from_files(run)


def test_dspy_reads_a_dspy_gepa_log_dir_with_the_gepa_layout(tmp_path):
    run = _copy(tmp_path, "gepa")
    assert _optimizer_dspy.from_files(run) == _optimizer_gepa.from_files(run)


def test_dspy_without_trial_1_is_refused(tmp_path):
    run = _copy(tmp_path, "dspy-mipro")
    _edit_json(run / "trial_logs.json", lambda t: t.pop("1"))
    with pytest.raises(oa.AdapterError, match="trial 1"):
        _optimizer_dspy.from_files(run)


@pytest.mark.parametrize("bad", [True, float("nan"), "inf", None, "x"])
def test_scores_are_finite_numbers(bad):
    with pytest.raises(oa.AdapterError):
        oa.decimal(bad, "score")


def test_checked_refuses_a_parent_listed_after_its_child():
    shape = _optimizer_gepa.from_files(FIX / "gepa")
    shape["candidates"].reverse()
    with pytest.raises(oa.AdapterError, match="not listed before it"):
        oa.checked(shape, "gepa")


def test_checked_refuses_rejects_without_a_stage():
    shape = _optimizer_dspy.from_files(FIX / "dspy-mipro")
    shape["stage"] = None
    with pytest.raises(oa.AdapterError, match="names the stage"):
        oa.checked(shape, "dspy")


def test_state_files_cover_the_pickle_and_the_json_by_digest(no_pickle):
    files = oa.state_files(_optimizer_gepa.ADAPTER, FIX / "gepa")
    assert [f["path"] for f in files] == ["candidates.json", "gepa_state.bin", "run_log.json"]
    dspy = oa.state_files(_optimizer_dspy.ADAPTER, FIX / "dspy-mipro")
    assert "evaluated_programs/program_-1.json" in [f["path"] for f in dspy]


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_state_files_refuse_a_symlink(tmp_path):
    run = _copy(tmp_path, "gepa")
    (tmp_path / "elsewhere.json").write_bytes(b"[]\n")
    (run / "run_log.json").unlink()
    (run / "run_log.json").symlink_to(tmp_path / "elsewhere.json")
    with pytest.raises(oa.AdapterError, match="symlink"):
        oa.state_files(_optimizer_gepa.ADAPTER, run)


def test_a_builtin_name_never_loads_a_plugin(monkeypatch):
    monkeypatch.setattr(plugins, "load", lambda *a: pytest.fail("a plugin was loaded"))
    assert oa.resolve("gepa").builtin and oa.resolve("dspy").pinned == "dspy==3.5.0"


def test_a_plugin_adapter_goes_through_the_allow_list(monkeypatch):
    calls = []

    class Plugin:
        pinned, state_globs = "acme-evolve==1.0", ("db/*.json",)

        @staticmethod
        def read(path):
            return {}

    def load(kind, name):
        calls.append((kind, name))
        if name != "acme":
            raise plugins.PluginError(f"optimizer plugin {name!r} not loaded: not allowed")
        return Plugin

    monkeypatch.setattr(plugins, "load", load)
    found = oa.resolve("acme")
    assert (found.builtin, found.pinned, found.state_globs) == (False, "acme-evolve==1.0",
                                                                ("db/*.json",))  # fmt: skip
    with pytest.raises(oa.AdapterError, match="not allowed"):
        oa.resolve("stranger")
    assert calls == [("optimizer", "acme"), ("optimizer", "stranger")]
    assert "optimizer" in plugins.GROUPS and plugins.REQUIRED["optimizer"] == ("read",)
