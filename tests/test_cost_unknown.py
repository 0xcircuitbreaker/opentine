"""A cost says what it does not cover, and a fork's shared steps count once."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opentine import _cost_export, cli
from opentine._cost_known import Known, run_known, run_tokens, step_facts, usd
from opentine.billing import RateCard, Usage, calculate
from opentine.graph import Run, RunStatus, StepKind
from opentine.repository import Repo

OLD = Path(__file__).parent / "fixtures" / "cost_statement_0_99_23"
CARD = RateCard("p:m", "p", "m", {"input": 1, "output": 2})


def _billing(status: str, cost: float = 0.0, warnings: tuple[str, ...] = ()) -> dict:
    return {
        "status": status,
        "amount_usd": str(cost) if status in ("complete", "unmetered") else None,
        "known_subtotal_usd": str(cost),
        "warnings": list(warnings),
    }


def _run(*calls: tuple[str, float], run_id: str = "r", usage: dict | None = None) -> Run:
    run = Run(run_id=run_id, model_info="m")
    for index, (status, cost) in enumerate(calls):
        run.add_step(
            StepKind.model,
            {"n": index},
            provider="p",
            usage=usage or {"input": 10, "output": 5},
            cost=cost,
            billing=_billing(status, cost),
        )
    run.status = RunStatus.completed
    return run


@pytest.fixture
def runs(tmp_path, monkeypatch):
    monkeypatch.setenv("COLUMNS", "300")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setattr(cli, "RUNS_DIR", tmp_path / ".tine_runs")
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".tine_runs").mkdir()

    def save(run: Run) -> str:
        path = tmp_path / ".tine_runs" / f"{run.id}.tine"
        run.save(path)
        return str(path)

    return save


def _out(capsys, *argv: str) -> str:
    cli.main(list(argv))
    return " ".join(capsys.readouterr().out.split())


@pytest.mark.parametrize(
    ("calls", "text"),
    [
        ([("unknown", 0.0)], "unknown"),
        ([("complete", 0.615)] * 2 + [("unknown", 0.0)] * 2, ">= $1.230 (2 of 4 calls unpriced)"),
        ([("complete", 0.000032)], "<$0.0001"),
        ([("unmetered", 0.0)], "$0.0000"),
        ([("partial", 0.5)], ">= $0.500 (1 of 1 calls partly priced)"),
    ],
)
def test_cost_ls_and_stats_use_the_same_words(runs, capsys, calls, text):
    path = runs(_run(*calls))
    assert f"total={text} tokens" in _out(capsys, "cost", path)
    assert f"cost={text}" in _out(capsys, "show", path)
    assert f"│ {text} │" in _out(capsys, "ls")
    assert f"cost={text} " in _out(capsys, "stats")
    rows = _out(capsys, "stats", "--group-by", "model")
    assert f"│ {text} │" in rows


def test_the_json_counts_the_calls_and_keeps_its_old_fields(runs, capsys):
    path = runs(_run(("complete", 0.25), ("unknown", 0.0), ("partial", 0.25)))
    want = {
        "cost_status": "partial",
        "calls": 3,
        "unknown_calls": 1,
        "partial_calls": 1,
        "past_promise_calls": 0,
    }
    cost = json.loads(_out(capsys, "cost", path, "--json"))
    (row,) = json.loads(_out(capsys, "ls", "--json"))["runs"]
    totals = json.loads(_out(capsys, "stats", "--json"))["totals"]
    for payload in (cost, row, totals):
        assert {key: payload[key] for key in want} == want
    assert cost["total_cost"] == row["cost"] == totals["cost_total"] == 0.5


def test_a_price_past_its_promised_date_is_an_amount_with_a_warning():
    from opentine.billing import PricingCatalog, bill

    card = RateCard.from_dict(
        {
            "id": "p:m",
            "provider": "p",
            "model": "m",
            "rates": {"input": "1"},
            "metadata": {"guaranteed_through": "2026-06-30"},
        }
    )
    billed = bill(
        "p", "m", Usage(input=500_000), effective_at="2026-07-01",
        catalog=PricingCatalog("sha256:0", (card,), "0"),
    )  # fmt: skip
    run = Run(run_id="r")
    run.add_step(StepKind.done, {}, provider="p", usage={"input": 500_000},
                 cost=0.5, billing=billed.to_dict())  # fmt: skip
    known = run_known(run)
    assert known.status == "complete"
    assert known.text() == "$0.500 (1 of 1 calls priced after the promised date)"


def test_a_call_with_no_billing_is_unknown_until_the_cli_reports_a_total():
    run = Run(run_id="r")
    usage = {"input": 10}
    run.add_step(StepKind.model, {"n": 1}, provider="anthropic", usage=usage)
    assert run_known(run).text() == "unknown"
    run.add_step(StepKind.done, {"event": "result"}, cost=0.5)  # Claude Code's own figure
    assert run_known(run) == Known(0.5, 1)
    run.add_step(StepKind.model, {"n": 2}, provider="anthropic", usage=usage)
    assert run_known(run).text() == ">= $0.500 (1 of 2 calls unpriced)"


def test_a_local_model_under_a_harness_is_free_and_a_tool_is_no_call():
    run = Run(run_id="r")
    run.add_step(StepKind.model, {}, provider="ollama", model_info="llama3.1", usage={"input": 1})
    run.add_step(StepKind.tool, {"name": "ls"})
    assert run_known(run).text() == "unknown"  # a name alone proves nothing
    run.metadata["harness"] = "goose"
    assert run_known(run) == Known(0.0, 1)


@pytest.mark.parametrize("name", ["cost", "ls", "stats"])
def test_a_free_run_is_still_zero(runs, capsys, name):
    path = runs(_run(("unmetered", 0.0)))
    argv = [name, path] if name == "cost" else [name]
    assert "$0.0000" in _out(capsys, *argv)


def test_a_fork_counts_the_steps_it_shares_once(runs, capsys):
    source = _run(("complete", 2.0), ("complete", 3.0), run_id="source")
    fork = source.fork(source.steps[0].id, new_run_id="fork")
    fork.add_step(StepKind.model, {"n": "new"}, provider="p", usage={"input": 10, "output": 5},
                  cost=0.5, billing=_billing("unknown"))  # fmt: skip
    runs(source)
    runs(fork)
    runs(_run(("complete", 2.0), run_id="other"))  # same content, but its own call
    totals = json.loads(_out(capsys, "stats", "--json", "--deep"))["totals"]
    assert totals["runs"] == 3
    assert totals["cost_total"] == 7.0  # 2 + 3 + 2; was 9 with the fork's copy of the first
    assert (totals["calls"], totals["unknown_calls"]) == (4, 1)
    assert totals["total_tokens"] == 4 * 15
    plain = json.loads(_out(capsys, "stats", "--json"))["totals"]
    assert plain["cost_total"] == 7.0 and "total_tokens" not in plain


def test_two_forks_of_a_run_that_is_gone_still_share_its_steps(runs, capsys):
    source = _run(("complete", 2.0), run_id="source")
    for name in ("a", "b"):
        runs(source.fork(source.steps[0].id, new_run_id=name))
    assert json.loads(_out(capsys, "stats", "--json"))["totals"]["cost_total"] == 2.0


def test_image_and_audio_tokens_are_shown_and_the_old_sum_stays(runs, capsys):
    usage = {"input": 10, "output": 10, "output_image": 1290, "total": 1310}
    run = _run(("complete", 0.25), usage=usage)
    run.add_step(StepKind.done, {}, provider="p", billing=_billing("unmetered"),
                 usage={"input_audio": 7, "audio_minutes": 3, "cache_read_audio": 2})  # fmt: skip
    path = runs(run)
    assert "tokens=1319 (in 19 / out 1300)" in _out(capsys, "cost", path)
    payload = json.loads(_out(capsys, "cost", path, "--json"))
    assert (payload["total_tokens"], payload["all_total_tokens"]) == (20, 1319)
    assert "tokens=1319 (in 19, out 1300)" in _out(capsys, "stats", "--deep")
    assert run_tokens(run)["all_total_tokens"] == run.total_tokens + 9


def test_a_statement_signed_by_an_older_release_still_verifies(runs, capsys):
    doc = _cost_export.load(OLD / "statement.json")
    run = Run.load(OLD / "run.tine")
    key = bytes.fromhex((OLD / "public_key.txt").read_text(encoding="ascii"))
    result = _cost_export.verify_statement(doc, run, key)
    assert result["ok"] and result["matches_run"] and result["signature"] == "verified"
    assert doc["aggregate"]["total_tokens"] == 26  # text tokens only, as it was signed
    assert run_tokens(run)["all_total_tokens"] == 1316
    assert run_known(run).text() == ">= $0.250 (1 of 2 calls unpriced)"


def test_a_repository_says_the_same(tmp_path, runs, capsys):
    repo = Repo.init(tmp_path)
    repo.put_run(_run(("complete", 0.25), ("unknown", 0.0)), ref="heads/main")
    assert "cost=>= $0.250 (1 of 2 calls unpriced)" in _out(capsys, "stats")
    totals = json.loads(_out(capsys, "stats", "--json"))["totals"]
    assert (totals["calls"], totals["unknown_calls"], totals["cost_total"]) == (2, 1, 0.25)


def test_repricing_says_what_it_could_not_price(runs, capsys):
    path = runs(_run(("unknown", 0.0)))
    assert "total=unknown priced=0 unknown=1" in _out(capsys, "pricing", "reprice", path)


def test_amounts_and_odd_records():
    assert [usd(value) for value in (0, 0.00005, 0.0001, 0.5)] == [
        "$0.0000",
        "<$0.0001",
        "$0.0001",
        "$0.500",
    ]
    run = Run(run_id="r")
    run.add_step(StepKind.model, {}, provider="p", usage={"input": 1}, billing={"status": 7})
    assert [fact.state for fact in step_facts(run.steps)] == ["unknown"]
    assert calculate(Usage(input=1), CARD).status == "complete"
