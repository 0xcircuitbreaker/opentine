"""The signed gate takes an eval of a run it holds only if the outputs were checked."""

from __future__ import annotations

import json

import pytest

from tests.promote_helpers import RUN_A, make_eval, policy
from tests.test_eval_compare import _tine
from tests.test_eval_result import Bench, record
from tests.test_promote import Room

UNBOUND = "advisory:eval.unbound"
pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")


@pytest.fixture
def bench(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_CONFIG_HOME", (tmp_path / "config").as_posix())
    return Bench(tmp_path, capsys)


def _checked(bench, name, dataset, run, repo):
    """An eval by the command: 40 items, 36 of them answered "yes"."""
    data, outputs = bench.base / f"{name}.jsonl", bench.base / f"{name}-outputs.jsonl"
    rows = [{"id": f"{dataset}-{i:03d}", "input": f"{dataset} {i}", "expected": "yes"}
            for i in range(40)]  # fmt: skip
    data.write_text("".join(json.dumps(row) + "\n" for row in rows), "utf-8")
    outputs.write_text("".join(
        json.dumps({"id": row["id"], "output": "yes" if i % 10 else "no", "run": run}) + "\n"
        for i, row in enumerate(rows)), "utf-8")  # fmt: skip
    code, row = _tine(bench.capsys, "eval", "run", data.as_posix(), "--outputs", outputs.as_posix(),
                      "--scorer", "exact", "--key",
                      bench.key.as_posix(), "--out", (bench.base / name).as_posix(), "--repo",
                      repo.as_posix(), "--json")  # fmt: skip
    assert code == 0, row
    return (bench.base / name).as_posix()


def _promote(bench, run, cand, hold, out, **rules):
    room = Room(bench.base)
    base = [make_eval(bench.base / f"{out}-{name}", RUN_A, lambda i: i % 2 == 0,
                      dataset=name).as_posix() for name in ("main", "hold")]  # fmt: skip
    argv = ["--baseline-evals", base[0], "--evals", cand, "--holdout", base[1], hold,
            "--approval", room.approve(bench.capsys, run).as_posix(), "--spent", "1", "--repo",
            (bench.base / "repo").as_posix()]  # fmt: skip
    return room.promote(bench.capsys, run, *argv, out=out, pol=policy(bench.base, **rules))


def _codes(row):
    return [r["code"] for r in row["refusals"]]


def test_an_eval_checked_elsewhere_does_not_promote_a_run_held_here(bench):
    run = record(bench.repo, {"text": "WRONG"})
    away = bench.base / "away"
    away.mkdir()
    pair = [_checked(bench, f"away-{d}", d, run, away) for d in ("main", "hold")]
    code, row = _promote(bench, run, *pair, "one")
    assert code == 1 and _codes(row) == ["promote.eval-unbound"] * 2
    assert "did not check the outputs" in row["refusals"][0]["detail"]


def test_an_eval_without_a_result_is_an_advisory_or_refused_by_the_policy(bench):
    run = record(bench.repo, {"text": "WRONG"})
    pair = [make_eval(bench.base / f"cand-{d}", run, lambda i: i % 10 != 0, dataset=d).as_posix()
            for d in ("main", "hold")]  # fmt: skip
    code, row = _promote(bench, run, *pair, "one", require_result=True)
    assert code == 1 and _codes(row) == ["promote.eval-unbound"] * 2
    assert "has no result.json" in row["refusals"][0]["detail"]
    code, row = _promote(bench, run, *pair, "two")
    assert code == 0 and [n["code"] for n in row["advisories"]].count(UNBOUND) == 2, row


def test_an_eval_checked_here_promotes(bench):
    run = record(bench.repo, {"text": "yes", "other": "no"})
    pair = [_checked(bench, f"here-{d}", d, run, bench.base / "repo") for d in ("main", "hold")]
    code, row = _promote(bench, run, *pair, "one")
    assert code == 0, row


def test_an_unchecked_baseline_is_an_advisory(bench):
    from opentine.promotion.guards import bound

    run = record(bench.repo, {"text": "WRONG"})
    folder = make_eval(bench.base / "base", run, lambda i: False)
    notes = []
    assert bound(bench.base / "repo", (folder, folder), notes, True)
    assert [note["code"] for note in notes] == [UNBOUND]
