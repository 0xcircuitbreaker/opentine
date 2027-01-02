"""Claude Code imports count every call once: workflow agents, reused ids, forks, telemetry."""

from __future__ import annotations

import json
import os

import pytest

from opentine._pricing_pass import price_events
from opentine._usage_anthropic import cache_writes, token_counts
from opentine.trace._import_helpers import IMPORT_WARNINGS
from opentine.trace._otel_log_import import otel_log_events
from opentine.trace._transcript_agents import agent_files
from opentine.trace._transcript_claude import claude_transcript_events

MODEL = "claude-opus-5-5"
WHEN = "2026-12-01T10:00:00Z"


def _usage(given=0, out=0, **extra):
    return {"input_tokens": given, "output_tokens": out, **extra}


def _call(message, request, usage, **extra):
    record = {
        "type": "assistant",
        "uuid": f"{message}-{request}",
        "sessionId": "s1",
        "timestamp": WHEN,
        "message": {
            "id": message,
            "model": MODEL,
            "role": "assistant",
            "content": [{"type": "text", "text": "x"}],
            "usage": usage,
        },
        **extra,
    }
    return record if request is None else {**record, "requestId": request}


def _write(path, *records):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(json.dumps(item).encode() + b"\n" for item in records))
    return path


def _calls(events):
    return [event for event in events if event.kind == "model"]


def _cost(events):
    priced = _calls(price_events(events, effective_at="2026-12-01"))
    assert {event.billing["status"] for event in priced} <= {"complete"}
    return sum(event.cost for event in priced)


def _warnings(events):
    return list((events[0].attributes or {}).get(IMPORT_WARNINGS, []))


def _workflow_session(tmp_path):
    started = {
        "type": "user",
        "uuid": "u1",
        "sessionId": "s1",
        "timestamp": WHEN,
        "toolUseResult": {"runId": "wf_1", "status": "async_launched"},
        "message": {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "started"}],
        },
    }
    main = _write(tmp_path / "s1.jsonl", _call("m1", "r1", _usage(1000, 1000)), started)
    runs = tmp_path / "s1" / "subagents" / "workflows"
    _write(runs / "wf_1" / "agent-a.jsonl", _call("m2", "r2", _usage(1_000_000, 100_000)))
    _write(runs / "wf_2" / "agent-a.jsonl", _call("m3", "r3", _usage(1000)))
    _write(runs / "wf_1" / "journal.jsonl", {"type": "started", "agentId": "a"})
    return main


def test_workflow_agents_are_imported_and_priced(tmp_path):
    main = _workflow_session(tmp_path)
    events = claude_transcript_events(main)
    assert len(agent_files(main)) == 2
    assert len(_calls(events)) == 3
    assert _cost(events) == pytest.approx(0.024 + 6.0 + 0.004)
    assert _warnings(events) == []
    assert len({event.span_id for event in events}) == len(events)


def test_a_workflow_agent_hangs_under_the_step_that_started_its_run(tmp_path):
    events = claude_transcript_events(_workflow_session(tmp_path))
    edges = [event for event in events if event.kind == "subagent"]
    assert [edge.parent_span_id for edge in edges] == ["tool:t1", None]


def test_agent_files_found_but_not_read_are_reported(tmp_path, monkeypatch):
    from opentine.trace import _transcript_agents

    main = _workflow_session(tmp_path)
    monkeypatch.setattr(_transcript_agents, "MAX_DEPTH", 1)
    events = claude_transcript_events(main)
    assert len(_calls(events)) == 1
    assert _warnings(events) == ["2 subagent transcript(s) not imported"]


@pytest.mark.skipif(os.name == "nt", reason="symlinks need a privilege on Windows")
def test_linked_agent_files_and_folders_are_reported_not_followed(tmp_path):
    outside = _write(tmp_path / "else" / "agent-x.jsonl", _call("m9", "r9", _usage(5)))
    main = _workflow_session(tmp_path)
    runs = tmp_path / "s1" / "subagents" / "workflows"
    (runs / "wf_3").symlink_to(outside.parent)
    (runs / "wf_1" / "agent-x.jsonl").symlink_to(outside)
    events = claude_transcript_events(main)
    assert len(_calls(events)) == 3
    assert _warnings(events) == ["2 subagent transcript(s) not imported"]


PROMPT = {
    "type": "user",
    "uuid": "u",
    "sessionId": "s1",
    "timestamp": WHEN,
    "message": {"role": "user", "content": "next"},
}


@pytest.mark.parametrize("between", [[], [PROMPT]])
def test_one_message_id_on_two_requests_is_two_calls(between):
    first, second = _call("msg", "r1", _usage(1000, 100)), _call("msg", "r2", _usage(5000, 900))
    events = claude_transcript_events([first, *between, second])
    assert [event.usage for event in _calls(events)] == [
        {"input": 1000, "output": 100},
        {"input": 5000, "output": 900},
    ]


@pytest.mark.parametrize("request_id", ["r1", None])
def test_a_true_copy_still_counts_once(request_id):
    first, copy = _call("msg", "r1", _usage(1000)), _call("msg", request_id, _usage(1000))
    assert len(_calls(claude_transcript_events([first, PROMPT, copy]))) == 1


def test_lines_a_fork_copied_are_context_without_cost():
    origin = {"sessionId": "parent", "messageUuid": "z"}
    copied = _call("m1", "r1", _usage(1_000_000), forkedFrom=origin)
    events = claude_transcript_events([copied, _call("m2", "r2", _usage(1000))])
    assert _cost(events) == pytest.approx(0.004)
    context = events[0]
    assert (context.kind, context.actor) == ("human", "assistant")
    assert context.inputs["text"] == "x" and not context.usage
    assert context.attributes["claude_code.forked_from"] == "parent"


def _log(**attributes):
    fields = {"event.name": "claude_code.api_request", "session.id": "s", "model": MODEL}
    listed = [
        {"key": key, "value": {"stringValue": str(value)}}
        for key, value in {**fields, **attributes}.items()
    ]
    record = {"timeUnixNano": "1796119200000000000", "attributes": listed}
    return {"resourceLogs": [{"scopeLogs": [{"logRecords": [record]}]}]}


def test_telemetry_one_hour_writes_use_the_split():
    events = otel_log_events(
        _log(
            cache_creation_tokens=1_000_000,
            cache_creation_5m_tokens=0,
            cache_creation_1h_tokens=1_000_000,
        )
    )
    assert events[0].usage == {"cache_write_1h": 1_000_000}
    assert _cost(events) == pytest.approx(8.0)
    assert _warnings(events) == []


@pytest.mark.parametrize("split", [{}, {"cache_creation_5m_tokens": 0}])
def test_a_telemetry_write_total_alone_warns_that_its_lifetime_is_assumed(split):
    events = otel_log_events(_log(cache_creation_tokens=1_000_000, **split))
    assert events[0].usage == {"cache_write_5m": 1_000_000}
    assert _warnings(events) == ["cache write lifetime not reported; priced as 5-minute writes"]


def test_a_telemetry_span_write_total_alone_warns_too():
    from opentine.trace.importers import otel_genai_events

    span = {
        "traceId": "a" * 32,
        "spanId": "b" * 16,
        "name": "claude_code.llm_request",
        "attributes": {"model": MODEL, "cache_creation_tokens": 5},
    }
    events = otel_genai_events([span])
    assert events[0].usage == {"cache_write_5m": 5}
    assert len(_warnings(events)) == 1


def test_a_write_total_larger_than_its_split_keeps_the_remainder():
    split = {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 40_000}
    usage = {"cache_creation_input_tokens": 100_000, "cache_creation": split}
    assert token_counts(usage) == {"cache_write_5m": 60_000, "cache_write_1h": 40_000}
    assert token_counts({"cache_creation": split}) == {"cache_write_1h": 40_000}


def test_a_copy_with_zeroed_counters_bills_nothing():
    assert cache_writes(0, 0, 200_000) == (0, 0)
