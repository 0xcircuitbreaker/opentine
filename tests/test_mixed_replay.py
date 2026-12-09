"""0.97: mixed replay -- request matching, served claims and their adversaries."""

from __future__ import annotations

import pytest

from opentine._mixed_check import check
from opentine._mixed_match import Pool, Unmatched, normalise, parse_serve, request_key
from opentine._mixed_replay import SERVED, MixedReplayError, run_mixed
from opentine.commands.verify_replay import cache_replay
from opentine.core import Run, RunStatus, StepKind
from tests.mixed_replay_helpers import FIXED, UNFIXED, incident, rebuild, write_code

SERVE = ["model", "tool:prices"]


@pytest.fixture
def source(tmp_path):
    return incident(tmp_path / "source.tine")


def test_the_incident_passes_with_the_fix_and_fails_without_it(source, tmp_path):
    fixed = run_mixed(source, FIXED, SERVE)
    unfixed = run_mixed(source, UNFIXED, SERVE)
    assert fixed.status == RunStatus.completed
    assert fixed.steps[-1].outputs["result"]["ok"] is True
    assert unfixed.status == RunStatus.failed
    assert unfixed.steps[-1].error["type"] == "ValueError"
    for run in (fixed, unfixed):
        assert check(run, source) == []
        path = tmp_path / f"{run.id}.tine"
        run.save(path)
        assert check(Run.load(path), source) == []  # the claims survive the round trip


def test_a_mixed_run_is_a_new_run_and_never_a_replay(source):
    mixed = run_mixed(source, FIXED, SERVE)
    assert mixed.id != source.id
    assert mixed.id != cache_replay(source, source.steps[-1].id).id
    assert "replay" not in mixed.metadata  # never reads as a cached replay
    record = mixed.metadata["mixed_replay"]
    assert record["source_run"] == source.id
    assert record["cut"] == {"serve": SERVE, "live": ["code"]}
    assert len(record["code_sha256"]) == 64
    # A second mixed run of the same code is another run, not the same name.
    assert run_mixed(source, FIXED, SERVE).id != mixed.id


def test_served_steps_name_their_source_step_oid(source):
    mixed = run_mixed(source, FIXED, SERVE)
    served = [s for s in mixed.steps if SERVED in s.tool_info]
    assert [s.tool_info[SERVED]["source_step"] for s in served] == [s.id for s in source.steps[:3]]
    assert mixed.metadata["mixed_replay"]["served"] == 3


def test_tool_call_ids_are_normalised_but_nothing_else_is():
    left = {"m": [{"tool_use_id": "toolu_1", "content": "x"}, {"tool_use_id": "toolu_2"}]}
    right = {"m": [{"tool_use_id": "call_9", "content": "x"}, {"tool_use_id": "call_8"}]}
    assert normalise(left) == normalise(right)
    assert request_key("model", left) == request_key("model", right)
    # One id reused is not two ids: the shapes differ, so the keys do.
    reused = {"m": [{"tool_use_id": "a", "content": "x"}, {"tool_use_id": "a"}]}
    assert request_key("model", reused) != request_key("model", left)
    # The boundary is part of the key.
    assert request_key("model", left) != request_key("tool:x", left)


def test_an_unmatched_request_fails_closed_with_no_nearest_match(source, tmp_path):
    code = FIXED.read_text(encoding="utf-8").replace("total the cart", "total the cart!")
    with pytest.raises(Unmatched, match="never falls back"):
        run_mixed(source, write_code(tmp_path / "near.py", code), SERVE)


def test_an_unserved_model_is_refused_and_an_unserved_tool_needs_code(source, tmp_path):
    with pytest.raises(MixedReplayError, match="no live model"):
        run_mixed(source, FIXED, ["tool:prices"])
    with pytest.raises(MixedReplayError, match="no implementation"):
        run_mixed(source, FIXED, ["model"])
    live = FIXED.read_text(encoding="utf-8").replace(
        'call["arguments"])', 'call["arguments"], impl=lambda a: {"prices": "3.5,4"})'
    )
    mixed = run_mixed(source, write_code(tmp_path / "live.py", live), ["model"])
    tool = [s for s in mixed.steps if s.kind == StepKind.tool][0]
    assert tool.tool_info.get("live") is True and SERVED not in tool.tool_info
    assert mixed.status == RunStatus.completed and check(mixed, source) == []


def test_parse_serve_refuses_unknown_boundaries():
    assert parse_serve("tool:a,model,tool:a") == ["model", "tool:a"]
    for bad in ("code", "tool:", "model,,tool:a", "tools:a"):
        with pytest.raises(ValueError):
            parse_serve(bad)


# ---- request-collision adversary ------------------------------------------ #


def _colliding(path):
    """Two recorded tool calls with the same normalised request, different responses."""
    run = Run(model_info="m")
    for value in ("first", "second"):
        run.add_step(StepKind.tool, inputs={"name": "t", "arguments": {"call_id": f"c-{value}"}},
                     outputs={"value": value}, tool_info={"name": "t"})  # fmt: skip
    run.save(path)
    return run


def test_colliding_requests_are_served_in_recorded_order_each_once(tmp_path):
    source = _colliding(tmp_path / "s.tine")
    pool = Pool(source, ["tool:t"])
    request = {"name": "t", "arguments": {"call_id": "live"}}
    assert pool.take("tool:t", request)[1].outputs == {"value": "first"}
    assert pool.take("tool:t", request)[1].outputs == {"value": "second"}
    with pytest.raises(Unmatched):
        pool.take("tool:t", request)  # exhausted: never re-served


def test_a_collision_served_out_of_order_or_twice_is_a_finding(tmp_path):
    source = _colliding(tmp_path / "s.tine")
    code = write_code(tmp_path / "c.py", "def run(b):\n    return [b.tool('t', {'call_id': 'x'})"
                      " for _ in range(2)]\n")  # fmt: skip
    mixed = run_mixed(source, code, ["tool:t"])
    assert check(mixed, source) == []
    tools = [s for s in mixed.steps if s.kind == StepKind.tool]

    def swap(i, f):
        if f["kind"] == StepKind.tool:
            other = tools[1 - i]
            f = {**f, "outputs": other.outputs, "tool_info": dict(other.tool_info)}
        return f

    assert any("recorded order" in p for p in check(rebuild(mixed, swap), source))

    def twice(i, f):
        return (
            {**f, "outputs": tools[0].outputs, "tool_info": dict(tools[0].tool_info)}
            if (f["kind"] == StepKind.tool)
            else f
        )

    assert any("served twice" in p for p in check(rebuild(mixed, twice), source))


# ---- forged-served-claim adversary ---------------------------------------- #


def _forge(mixed, index, changes):
    def mutate(i, f):
        return {**f, **changes(f)} if i == index else f

    return rebuild(mixed, mutate)


@pytest.mark.parametrize(
    "forge, finding",
    [
        (lambda f: {"outputs": {"prices": "3,4"}}, "response is not source step"),
        (lambda f: {"tool_info": {**f["tool_info"], SERVED: {**f["tool_info"][SERVED],
                     "source_step": "0" * 64}}}, "names no step of the source"),
        (lambda f: {"tool_info": {**f["tool_info"], SERVED: {**f["tool_info"][SERVED],
                     "source_run": "other"}}}, "another source run"),
        (lambda f: {"tool_info": {**f["tool_info"], SERVED: {**f["tool_info"][SERVED],
                     "request": "f" * 64}}}, "request key is wrong"),
        (lambda f: {"inputs": {**f["inputs"], "arguments": {"cart": "c2"}}}, "request does not"),
        (lambda f: {"tool_info": {"name": "prices", "live": True}}, "has no served claim"),
        (lambda f: {"tool_info": {**f["tool_info"], SERVED: "yes"}}, "malformed served claim"),
    ],
)  # fmt: skip
def test_a_forged_served_claim_is_a_finding(source, forge, finding):
    mixed = run_mixed(source, FIXED, SERVE)
    tool_index = next(i for i, s in enumerate(mixed.steps) if s.kind == StepKind.tool)
    problems = check(_forge(mixed, tool_index, changes=forge), source)
    assert any(finding in p for p in problems), problems


def test_a_claim_at_a_boundary_the_cut_does_not_serve_is_a_finding(source):
    mixed = run_mixed(source, FIXED, SERVE)
    record = {**mixed.metadata["mixed_replay"], "cut": {"serve": ["model"], "live": ["code"]}}
    forged = rebuild(mixed, lambda i, f: f)
    forged.metadata["mixed_replay"] = record
    assert any("does not serve" in p for p in check(forged, source))


def test_a_mixed_run_dressed_as_a_replay_or_checked_against_another_source_fails(source, tmp_path):
    mixed = run_mixed(source, FIXED, SERVE)
    dressed = rebuild(mixed, lambda i, f: f)
    dressed.metadata["replay"] = {"mode": "cache", "source_run": source.id, "reused_steps": 3}
    assert any("pass for a cached replay" in p for p in check(dressed, source))
    other = incident(tmp_path / "other.tine")
    assert any("another source run" in p for p in check(mixed, other))
    plain = Run(model_info="m")
    assert check(plain, source) == ["the run carries no well-formed opentine.replay.mixed record"]
