"""A Claude Code session with more events than one run holds, and what an import says."""

from __future__ import annotations

import json

import pytest

from opentine import cli
from opentine._cost_known import run_known
from opentine.commands.stats_v3 import aggregate, collect
from opentine.core import Run
from opentine.repository import Repo
from opentine.trace import _transcript_agents, recorder
from opentine.trace._transcript_claude import claude_transcript_events
from opentine.trace.recorder import MAX_RECORDED_EVENTS

WARNINGS = "opentine.import_warnings"


def _call(number, prefix="m", **usage):
    return {
        "sessionId": "s",
        "timestamp": "2026-12-01T00:00:00Z",
        "type": "assistant",
        "uuid": f"{prefix}{number}",
        "requestId": f"r-{prefix}{number}",
        "message": {
            "id": f"{prefix}{number}",
            "model": "claude-opus-5-5",
            "content": [{"type": "text", "text": "x"}],
            "usage": {"input_tokens": 10, "output_tokens": 5, **usage},
        },
    }


def _user(number, content, **fields):
    message = {"role": "user", "content": content}
    return {**_call(number), "type": "user", "uuid": f"u{number}", "message": message, **fields}


def _write(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(json.dumps(line).encode() + b"\n" for line in lines))
    return path


def _session(tmp_path, calls, agents):
    """A session of *calls* responses that starts one agent per entry of *agents*."""
    main = [_user("start", "go"), *(_call(n) for n in range(calls))]
    for name, size in agents.items():
        result = [{"type": "tool_result", "tool_use_id": f"t-{name}", "content": "ok"}]
        main.append(_user(name, result, toolUseResult={"agentId": name}))
        lines = [_call(n, prefix=f"{name}-") for n in range(size)]
        _write(tmp_path / "s" / "subagents" / "workflows" / "wf_1" / f"agent-{name}.jsonl", lines)
    return _write(tmp_path / "s.jsonl", main)


def _tine(capsys, *argv):
    cli.main([str(item) for item in argv])
    return capsys.readouterr().out


def test_a_session_above_the_run_limit_keeps_what_fits_and_says_what_does_not(tmp_path, capsys):
    source = _session(tmp_path, 1_500, {"a": 700, "b": 900, "c": 300})
    assert len(claude_transcript_events(source)) > MAX_RECORDED_EVENTS
    saved = tmp_path / "a.tine"
    payload = json.loads(_tine(capsys, "import", source, "--save", saved, "--json"))
    assert payload["events_imported"] == 1_504 + 701 + 301  # b does not fit, c still does
    (warning,) = payload["warnings"]
    assert "1 subagent(s) not imported, with 900 model call(s) and 13500 token(s)" in warning
    assert "--fleet" in warning
    known = run_known(Run.load(saved))
    assert (known.calls, known.unknown) == (3_400, 3_400)


@pytest.fixture
def small_runs(monkeypatch):
    monkeypatch.setattr(recorder, "MAX_RECORDED_EVENTS", 12)


def test_a_cost_without_every_subagent_is_a_lower_bound(tmp_path, capsys, small_runs, monkeypatch):
    monkeypatch.setenv("COLUMNS", "300")
    source = _session(tmp_path, 2, {"a": 5, "b": 9})
    saved, repo = tmp_path / "a.tine", tmp_path / "r"
    Repo.init(repo)
    out = _tine(capsys, "import", source, "--save", saved, "--repo", repo, "--price")
    assert "Warning: 1 subagent(s) not imported, with 9 model call(s)" in out
    assert "total=>= $" in (cost := _tine(capsys, "cost", saved))
    assert "(9 of 16 calls unpriced)" in cost
    totals = aggregate(collect(Repo.open(repo))["runs"])
    assert (totals["cost_status"], totals["unknown_calls"], totals["calls"]) == ("partial", 9, 16)


def test_a_subagent_is_not_kept_without_the_one_that_started_it(tmp_path, capsys, small_runs):
    source = _session(tmp_path, 2, {"a": 9})
    folder = tmp_path / "s" / "subagents" / "workflows" / "wf_1"
    result = [{"type": "tool_result", "tool_use_id": "t", "content": "ok"}]
    with (folder / "agent-a.jsonl").open("ab") as handle:
        handle.write(json.dumps(_user("n", result, toolUseResult={"agentId": "n"})).encode())
    _write(folder / "agent-n.jsonl", [_call(0, prefix="n-")])
    args = ("import", source, "--save", tmp_path / "a.tine", "--json")
    payload = json.loads(_tine(capsys, *args))
    assert payload["events_imported"] == 4
    assert "2 subagent(s) not imported, with 10 model call(s)" in payload["warnings"][0]


def test_a_fleet_holds_every_subagent_of_a_large_session(tmp_path, capsys, small_runs):
    source = _session(tmp_path, 6, {"a": 3, "b": 9, "c": 20})
    Repo.init(tmp_path / "r")
    args = ("import", source, "--repo", tmp_path / "r", "--fleet", "--json")
    payload = json.loads(_tine(capsys, *args))
    members = {item["agent_id"]: item for item in payload["fleet"]["members"]}
    assert set(members) == {"a", "b"}  # c is too large for a run of its own
    assert "1 subagent(s) not imported, with 20 model call(s)" in payload["warnings"][0]
    repo = Repo.open(tmp_path / "r")
    steps = {name: len(repo.load_run(item["run_id"]).steps) for name, item in members.items()}
    assert steps == {"a": 4, "b": 10}  # its own steps, without the session's before them
    assert all(item["spawn_step"] for item in members.values())


def test_a_session_too_long_by_itself_is_still_refused(tmp_path, capsys, small_runs):
    source = _session(tmp_path, 20, {"a": 1})
    with pytest.raises(SystemExit):
        cli.main(["import", str(source), "--save", str(tmp_path / "a.tine")])
    assert "limited to 12 events" in " ".join(capsys.readouterr().err.split())


def test_a_large_session_leaves_the_byte_budget_of_its_agents_alone(tmp_path, monkeypatch):
    source = _session(tmp_path, 40, {"a": 3, "b": 3, "c": 30})
    size = (tmp_path / "s/subagents/workflows/wf_1/agent-c.jsonl").stat().st_size
    monkeypatch.setattr(_transcript_agents, "MAX_SOURCE_BYTES", size)
    assert source.stat().st_size > size
    events = claude_transcript_events(source)
    assert sum(item.kind == "model" for item in events) == 76
    assert WARNINGS not in events[0].attributes
    monkeypatch.setattr(_transcript_agents, "MAX_SOURCE_BYTES", size - 1)  # one file's limit
    events = claude_transcript_events(source)
    assert sum(item.kind == "model" for item in events) == 46
    assert events[0].attributes[WARNINGS] == ["1 subagent transcript(s) not imported"]


def test_an_unread_agent_file_is_named_and_counted(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "300")
    monkeypatch.setattr(_transcript_agents, "MAX_AGENT_FILES", 1)
    source = _session(tmp_path, 1, {"a": 1, "b": 1})
    saved = tmp_path / "a.tine"
    out = _tine(capsys, "import", source, "--save", saved, "--price")
    assert "Warning: 1 subagent transcript(s) not imported" in out
    assert "(1 of 3 calls unpriced)" in _tine(capsys, "cost", saved)


def test_an_import_with_nothing_to_say_has_no_warnings(tmp_path, capsys):
    source = _session(tmp_path, 1, {"a": 1})
    args = ("import", source, "--save", tmp_path / "a.tine")
    assert "Warning" not in _tine(capsys, *args)
    assert json.loads(_tine(capsys, *args, "--force", "--json"))["warnings"] == []


def _stats(path):
    return aggregate(collect(Repo.open(path))["runs"])


def _counts(totals):
    return totals["cost_status"], totals["calls"], totals["unknown_calls"]


def test_a_plain_import_then_a_fleet_count_the_session_once(tmp_path, capsys, small_runs):
    source = _session(tmp_path, 3, {"a": 3, "b": 3, "c": 3})  # one of them fits
    both, alone = tmp_path / "both", tmp_path / "alone"
    for path, flags in ((both, ()), (both, ("--fleet",)), (alone, ("--fleet",))):
        if not path.exists():
            Repo.init(path)
        _tine(capsys, "import", source, "--repo", path, "--price", *flags)
    totals, expected = _stats(both), _stats(alone)
    assert _counts(totals) == _counts(expected) == ("complete", 12, 0)
    assert totals["cost_total"] == pytest.approx(expected["cost_total"])


def test_a_fleet_then_a_plain_import_count_the_session_once(tmp_path, capsys, small_runs):
    source, repo = _session(tmp_path, 2, {"a": 5, "b": 9}), tmp_path / "r"
    Repo.init(repo)
    _tine(capsys, "import", source, "--repo", repo, "--price", "--fleet")
    before = _stats(repo)
    _tine(capsys, "import", source, "--repo", repo, "--price")
    assert _counts(_stats(repo)) == _counts(before) == ("complete", 16, 0)
    assert _stats(repo)["cost_total"] == pytest.approx(before["cost_total"])


def test_a_growing_session_is_followed_on_one_ref(tmp_path, capsys, small_runs):
    args = ("--repo", tmp_path / "r", "--ref", "heads/follow", "--price")
    Repo.init(tmp_path / "r")
    _tine(capsys, "import", _session(tmp_path, 2, {"a": 5, "b": 9}), *args)
    source = tmp_path / "s.jsonl"
    with source.open("ab") as handle:  # the session, and a subagent that did not fit, go on
        handle.write(json.dumps(_call(99)).encode() + b"\n")
    with (tmp_path / "s/subagents/workflows/wf_1/agent-b.jsonl").open("ab") as handle:
        handle.write(json.dumps(_call(99, prefix="b-")).encode() + b"\n")
    _tine(capsys, "import", source, *args)
    assert _counts(_stats(tmp_path / "r")) == ("partial", 18, 10)


def test_a_subagent_that_starts_later_takes_no_earlier_ones_place(tmp_path, capsys, small_runs):
    source = _session(tmp_path, 2, {"b": 5})
    folder = tmp_path / "s/subagents/workflows/wf_1"
    late = [{**_call(n, prefix="a-"), "timestamp": "2026-12-02T00:00:00Z"} for n in range(5)]
    _write(folder / "agent-a.jsonl", late)
    args = ("import", source, "--save", tmp_path / "a.tine")
    _tine(capsys, *args)
    steps = Run.load(tmp_path / "a.tine").steps
    assert [step.inputs["agent_id"] for step in steps if "agent_id" in step.inputs] == ["b"]


def test_what_was_left_out_is_kept_with_the_run_and_brought_up_to_date(
    tmp_path, capsys, small_runs
):
    source, path = _session(tmp_path, 2, {"a": 5, "b": 9}), tmp_path / "r"
    Repo.init(path)
    _tine(capsys, "import", source, "--repo", path)
    run = (repo := Repo.open(path)).load_run(repo.read_ref("heads/main"))
    assert all("not imported" not in str(step.attributes) for step in run.steps)
    assert run.metadata["opentine.import_left_out"]["calls"] == 9
    with (tmp_path / "s/subagents/workflows/wf_1/agent-b.jsonl").open("ab") as handle:
        handle.write(json.dumps(_call(99, prefix="b-")).encode() + b"\n")
    out = json.loads(_tine(capsys, "import", source, "--repo", path, "--json"))
    assert out["already_imported"] is True
    again = Repo.open(path).load_run(run.id)
    assert again.metadata["opentine.import_left_out"]["calls"] == 10
    assert again.metadata["agent_identity"] == run.metadata["agent_identity"]


def test_a_fleet_says_what_its_cost_does_not_cover(tmp_path, capsys, small_runs, monkeypatch):
    monkeypatch.setenv("COLUMNS", "300")
    source, path = _session(tmp_path, 2, {"a": 3, "b": 20}), tmp_path / "r"
    Repo.init(path)
    assert "cost unknown" in _tine(capsys, "import", source, "--repo", path, "--fleet")
    priced = ("import", source, "--repo", path, "--fleet", "--price")
    out = _tine(capsys, *priced)
    assert "(20 of 25 calls unpriced)" in out and "cost >= $" in out
    payload = json.loads(_tine(capsys, *priced, "--json"))
    facts = [payload[name] for name in ("cost_status", "calls", "unknown_calls", "partial_calls")]
    assert facts == ["partial", 25, 20, 0]
    args = ("fleet", "cost", payload["fleet"]["root"], "--repo", path)
    with pytest.raises(SystemExit):
        cli.main([str(item) for item in args])
    assert "(20 of 25 calls unpriced)" in capsys.readouterr().out


def test_cost_names_no_model_for_the_calls_that_were_left_out(tmp_path, capsys, small_runs):
    source, saved = _session(tmp_path, 2, {"a": 5, "b": 9}), tmp_path / "a.tine"
    _tine(capsys, "import", source, "--save", saved, "--price")
    out = _tine(capsys, "cost", saved)
    (model,) = (line for line in out.splitlines() if "claude-opus-5-5" in line)
    assert ">=" not in model and "unpriced" not in model
    assert "(not imported)" in out and "unknown (9 calls)" in out
    assert "tokens=>= 105 " in out
