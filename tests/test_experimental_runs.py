"""An experiment is not promoted until it has been evaluated as a normal run."""

from __future__ import annotations

import pytest

from opentine import _experimental
from opentine.repository import Repo
from opentine.repository._annotations import write_run_annotation
from opentine.repository._reflog import read_reflog
from tests.promote_helpers import RUN_A, RUN_B, make_eval, policy
from tests.test_eval_compare import _tine
from tests.test_eval_result import Bench, record
from tests.test_promote import Room

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")


@pytest.fixture
def bench(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_CONFIG_HOME", (tmp_path / "config").as_posix())
    return Bench(tmp_path, capsys)


def _refused(repo, run):
    with pytest.raises(ValueError, match="promote.experimental-run") as caught:
        repo.promote(run, "prod")
    assert repo.read_ref("promotions/prod") is None
    return str(caught.value)


def _branch(bench, *argv):
    root = (bench.base / "repo").as_posix()
    assert _tine(bench.capsys, "repo", "branch", *argv, "--repo", root, "--json")[0] == 0


def test_an_experiment_is_promoted_only_after_a_normal_evaluation(bench):
    run = record(bench.repo, {"text": "Paris"}, ref="experiments/try")
    assert "tine repo branch" in _refused(bench.repo, run)
    # An eval of the experiment does not clear it, not even once it has a branch.
    code, row = bench.eval([("Paris", run)], "first")
    assert code == 0
    claim = bench.repo.get(row["attestations"][0]).payload()["claim"]
    assert claim["experimental"] is True
    _branch(bench, "kept", run)
    assert "no eval result" in _refused(bench.repo, run)
    assert bench.eval([("Paris", run)], "second")[0] == 0
    bench.repo.promote(run, "prod")
    assert bench.repo.read_ref("promotions/prod") == run


def test_deleting_the_experiment_ref_changes_nothing(bench):
    run = record(bench.repo, {"text": "Paris"}, ref="experiments/try")
    _branch(bench, "-d", "experiments/try")
    assert "experiments/try" in _refused(bench.repo, run)


def test_a_normal_run_an_experiment_started_from_stays_normal(bench):
    run = record(bench.repo, {"text": "Paris"})
    _branch(bench, "experiments/try", run)
    assert read_reflog(bench.repo.path, "experiments/try")[0]["new"] == run
    bench.repo.promote(run, "prod")


@pytest.mark.parametrize("marker", _experimental.MARKERS)
def test_a_marked_run_and_its_forks_are_never_promoted(bench, marker):
    run = record(bench.repo, {"text": "Paris"})
    write_run_annotation(bench.repo, run, {marker: "what if"}, [])
    assert bench.eval([("Paris", run)])[0] == 0
    assert marker in _refused(bench.repo, run)
    fork = bench.repo.fork(run, bench.repo.get(run).payload()["events"][0],
                           overrides={"model": "m2"}, ref="heads/fork")  # fmt: skip
    assert marker in _refused(bench.repo, fork)


def test_a_run_that_holds_an_edited_step_is_never_promoted(bench):
    run = record(bench.repo, {"text": "Paris"})
    event = bench.repo.get(run).payload()["events"][0]
    edited = bench.repo.fork(run, event, ref="heads/what-if",
                             overrides={"edit": [("inputs.prompt", "else")]})  # fmt: skip
    assert "edited by a fork" in _refused(bench.repo, edited)
    fork = bench.repo.fork(edited, bench.repo.get(edited).payload()["events"][0],
                           overrides={"model": "m2"}, ref="heads/next")  # fmt: skip
    assert "edited by a fork" in _refused(bench.repo, fork)
    bench.repo.promote(run, "prod")


def test_a_copied_ref_is_checked_only_under_a_floor(bench):
    """Replication copies refs as they are; only a floor refuses them."""
    run = record(bench.repo, {"text": "Paris"}, ref="experiments/try")
    bench.repo.update_ref("promotions/old", run, expected_old=None)
    (bench.repo.path / "promotion.toml").write_text("[require]\nadmission = []\n", "utf-8")
    with pytest.raises(ValueError, match="promote.experimental-run"):
        bench.repo.update_ref("promotions/new", run, expected_old=None)


def test_the_signed_gate_refuses_an_experiment(bench, tmp_path):
    room = Room(tmp_path)
    run = record(bench.repo, {"text": "yes"}, ref="experiments/try")

    def pair(name, dataset):
        return [make_eval(tmp_path / f"{name}-{side}", oid, passing, dataset=dataset).as_posix()
                for side, oid, passing in (("base", RUN_A, lambda i: i % 2 == 0),
                                           ("cand", run, lambda i: i % 10 != 0))]  # fmt: skip

    main, hold = pair("main", "main"), pair("hold", "hold")

    def promote(out, **pol):
        argv = ["--baseline-evals", main[0], "--evals", main[1], "--holdout", *hold, "--approval",
                room.approve(bench.capsys, run).as_posix(), "--spent", "1", "--repo",
                (tmp_path / "repo").as_posix()]  # fmt: skip
        return room.promote(bench.capsys, run, *argv, out=out, pol=policy(tmp_path, **pol))

    code, row = promote("one")
    assert code == 1 and [r["code"] for r in row["refusals"]] == ["promote.experimental-run"]
    _branch(bench, "kept", run)
    assert bench.eval([("yes", run)])[0] == 0
    code, row = promote("two")
    assert code == 0, row
    # A result signed by a key the policy does not trust clears nothing.
    assert _experimental.refusals(bench.repo, run, {"sha256:" + "0" * 64})


def test_a_run_held_elsewhere_is_not_judged_here(bench):
    from opentine.promotion.guards import experimental

    assert experimental(bench.base / "repo", RUN_B, []) == []


def _repo_cli(bench, *argv):
    root = (bench.base / "repo").as_posix()
    code, row = _tine(bench.capsys, *argv, "--repo", root, "--json")
    assert code == 0, row
    return row


def _edited(bench, ref="heads/what-if"):
    run = record(bench.repo, {"text": "Lyon"}, ref="heads/base", time=5.0)
    event = bench.repo.get(run).payload()["events"][0]
    edit = {"edit": [("inputs.prompt", "else")]}
    return bench.repo.fork(run, event, ref=ref, overrides=edit)


def _marked(bench):
    run = record(bench.repo, {"text": "Lyon"}, ref="heads/marked", time=6.0)
    write_run_annotation(bench.repo, run, {_experimental.MARKERS[0]: True}, [])
    return run


def test_a_fork_of_an_experiment_needs_an_evaluation_of_its_own(bench):
    run = record(bench.repo, {"text": "Paris"}, ref="experiments/try")
    event = bench.repo.get(run).payload()["events"][0]
    fork = bench.repo.fork(run, event, ref="heads/x")
    why = _refused(bench.repo, fork)
    assert "made from" in why and run in why and "experiments/try" in why
    assert "trusted" not in why  # no floor names a key here
    assert bench.eval([("Paris", fork)])[0] == 0
    bench.repo.promote(fork, "prod")


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
@pytest.mark.parametrize("source", [_edited, _marked])
def test_a_merge_does_not_clear_an_edited_or_marked_run(bench, source, order):
    pair = (record(bench.repo, {"text": "Paris"}), source(bench))
    row = _repo_cli(bench, "merge", pair[order[0]], pair[order[1]], "--ref", "heads/mg")
    assert row["run"] == bench.repo.read_ref("heads/mg")
    assert bench.eval([("Paris", row["run"])])[0] == 0
    _refused(bench.repo, row["run"])


def test_a_merge_of_an_experiment_is_cleared_by_its_own_evaluation(bench):
    normal = record(bench.repo, {"text": "Paris"})
    tried = record(bench.repo, {"text": "Lyon"}, ref="experiments/try", time=2.0)
    merged = _repo_cli(bench, "merge", normal, tried, "--ref", "heads/mg")["run"]
    assert "experiments/try" in _refused(bench.repo, merged)
    assert bench.eval([("Paris", merged)])[0] == 0
    bench.repo.promote(merged, "prod")


@pytest.mark.parametrize("source", [_edited, _marked])
def test_a_picked_step_keeps_what_its_run_was(bench, source):
    run, other = record(bench.repo, {"text": "Paris"}), source(bench)
    argv = ("repo", "cherry-pick", f"{other}:1", "--onto", run)
    once = _repo_cli(bench, *argv, "--ref", "heads/once")["run_id"]
    assert bench.eval([("Paris", once)])[0] == 0
    _refused(bench.repo, once)
    second = record(bench.repo, {"text": "Rome"}, ref="heads/second", time=9.0)
    twice = _repo_cli(bench, "repo", "cherry-pick", f"{once}:2", "--onto", second, "--ref",
                      "heads/twice")["run_id"]  # fmt: skip
    _refused(bench.repo, twice)


def test_a_step_picked_from_an_experiment_needs_an_evaluation(bench):
    run = record(bench.repo, {"text": "Paris"})
    tried = record(bench.repo, {"text": "Lyon"}, ref="experiments/try", time=2.0)
    picked = _repo_cli(bench, "repo", "cherry-pick", f"{tried}:1", "--onto", run, "--ref",
                       "heads/cp")["run_id"]  # fmt: skip
    assert tried in _refused(bench.repo, picked)
    assert bench.eval([("Paris", picked)])[0] == 0
    bench.repo.promote(picked, "prod")


def test_a_step_a_normal_run_shares_with_an_experiment_is_normal(bench):
    source = record(bench.repo, {"text": "Rome"}, ref="heads/source", time=3.0)
    event = bench.repo.get(source).payload()["events"][0]
    bench.repo.fork(source, event, overrides={"model": "m2"}, ref="experiments/try")
    run = record(bench.repo, {"text": "Paris"})
    picked = _repo_cli(bench, "repo", "cherry-pick", f"{source}:1", "--onto", run, "--ref",
                       "heads/cp")["run_id"]  # fmt: skip
    bench.repo.promote(picked, "prod")


def test_removing_a_marker_changes_nothing(bench):
    run = _marked(bench)
    write_run_annotation(bench.repo, run, {}, [])
    assert _experimental.MARKERS[0] in _refused(bench.repo, run)


def test_a_copy_without_the_experiment_ref_is_judged_by_what_it_holds(bench, tmp_path):
    """Documented: a bundle of heads/* carries neither experiments/* nor a reflog."""
    from opentine import _bundle

    run = record(bench.repo, {"text": "Paris"}, ref="experiments/try")
    _branch(bench, "kept", run)
    _refused(bench.repo, run)
    copies = []
    for name, refs in (("part", ["heads/kept"]), ("all", ["heads/kept", "experiments/try"])):
        copy = Repo.init(tmp_path / name)
        _bundle.unbundle(copy, _bundle.create(bench.repo, refs), "origin")
        copies.append(_experimental.standing(copy, run).ref)
    assert copies == [None, "remotes/origin/experiments/try"]
    marked = _marked(bench)  # a marker is held by the run and goes with it
    copy = Repo.init(tmp_path / "marked")
    _bundle.unbundle(copy, _bundle.create(bench.repo, ["heads/marked"]), "origin")
    assert _experimental.standing(copy, marked).marked
