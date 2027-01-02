"""Codex session files: cache writes, tiers, forks, compaction and moving totals."""

from __future__ import annotations

import json

import pytest

from opentine._pricing_pass import price_events
from opentine.trace._import_helpers import IMPORT_WARNINGS
from opentine.trace._otel_log_import import otel_log_events
from opentine.trace._transcript_codex import codex_session_events

WHEN = "2026-12-01T10:00:00Z"
MODEL = "gpt-6-astra"


def _line(kind, **payload):
    return {"timestamp": WHEN, "type": kind, "payload": payload}


def _event(kind, **payload):
    return _line("event_msg", type=kind, **payload)


def _tokens(given=0, out=0, cached=0, written=0, reasoning=0):
    return {
        "input_tokens": given,
        "cached_input_tokens": cached,
        "cache_write_input_tokens": written,
        "output_tokens": out,
        "reasoning_output_tokens": reasoning,
        "total_tokens": given + out,
    }


def _count(last, total):
    return _event("token_count", info={"last_token_usage": last, "total_token_usage": total})


def _settings(tier="default", thread="t", **settings):
    snapshot = {"model": MODEL, "model_provider_id": "openai", **settings}
    if tier:
        snapshot["service_tier"] = tier
    return _event("thread_settings_applied", thread_id=thread, thread_settings=snapshot)


def _record(response, usage, thread="t", model=MODEL):
    return _line(
        "token_usage_record", thread_id=thread, response_id=response, model=model, usage=usage
    )


def _meta(thread="t", **extra):
    return _line("session_meta", id=thread, model_provider="openai", **extra)


START = [_meta(), _line("turn_context", model=MODEL), _settings()]


def _read(*lines, start=START):
    events = codex_session_events([json.dumps(line) for line in [*start, *lines]])
    priced = price_events(events, effective_at="2026-12-01")
    calls = [event for event in priced if event.kind == "model"]
    return events, calls, sum(event.cost for event in calls)


def _warnings(events):
    return list((events[0].attributes or {}).get(IMPORT_WARNINGS, []))


def test_cache_writes_are_taken_out_of_input():
    usage = _tokens(100_000, 1000, cached=20_000, written=70_000)
    events, calls, cost = _read(_count(usage, usage))
    assert calls[0].usage == {
        "input": 10_000,
        "output": 1000,
        "cache_read": 20_000,
        "cache_write_5m": 70_000,
    }
    assert cost == pytest.approx(1.045) and _warnings(events) == []


def test_the_service_tier_follows_changes_within_a_session():
    one, two = _tokens(100_000, 1000), _tokens(200_000, 2000)
    _, calls, cost = _read(_count(one, one), _settings("priority"), _count(one, two))
    assert [call.inputs["service_tier"] for call in calls] == ["default", "priority"]
    assert cost == pytest.approx(1.05 + 2.10)


@pytest.mark.parametrize("settings", [[], [_settings(tier=None)]])
def test_an_unstated_tier_warns(settings):
    usage = _tokens(100_000, 1000)
    events, _, cost = _read(*settings, _count(usage, usage), start=START[:2])
    assert cost == pytest.approx(1.05)
    assert _warnings(events) == [
        "1 Codex call(s) state no service tier; priced at the standard rate"
    ]


PARENT, CHILD = _tokens(100_000, 1000), _tokens(10_000, 100)
FORK = [_meta("child", forked_from_id="parent"), _meta("parent"), START[1]]
BOTH = _tokens(110_000, 1100)


def test_a_forks_copied_history_adds_no_cost():
    events, calls, cost = _read(
        _settings(thread="parent"),
        _count(PARENT, PARENT),
        _settings(thread="child"),
        _count(CHILD, BOTH),
        start=FORK,
    )
    assert cost == pytest.approx(0.105) and len(calls) == 1
    assert {event.trace_id for event in events} == {"child"}
    assert [e.kind for e in events] == ["human", "model"]
    assert events[0].attributes["codex.copied_context"] is True
    assert _warnings(events) == []


def test_a_forks_own_usage_record_also_marks_where_it_starts():
    _, calls, cost = _read(
        _record("r1", PARENT, thread="parent"),
        _count(PARENT, PARENT),
        _record("r2", CHILD, thread="child"),
        _count(CHILD, BOTH),
        start=FORK,
    )
    assert cost == pytest.approx(0.105) and len(calls) == 1


def test_a_fork_whose_start_cannot_be_proved_warns():
    events, calls, _ = _read(_count(PARENT, PARENT), _count(CHILD, BOTH), start=FORK)
    assert len(calls) == 2
    assert "forked session: some calls may be copied from its parent" in _warnings(events)


COMPACTION = _tokens(200_000, 5000)


def test_a_compaction_outside_the_running_total_counts_once_per_response():
    _, calls, cost = _read(
        _record("r1", PARENT),
        _count(PARENT, PARENT),
        _record("c1", COMPACTION),
        _record("c1", COMPACTION),
        _record("r2", CHILD),
        _count(CHILD, BOTH),
    )
    assert len(calls) == 3
    assert cost == pytest.approx(1.05 + 2.25 + 0.105)


def test_a_compaction_the_running_total_includes_is_not_counted_again():
    together = _tokens(300_000, 6000)
    _, calls, cost = _read(
        _record("r1", PARENT),
        _count(PARENT, PARENT),
        _record("c1", COMPACTION),
        _count(COMPACTION, together),
    )
    assert len(calls) == 2 and cost == pytest.approx(1.05 + 2.25)


def test_a_small_compaction_record_does_not_hide_the_next_call():
    small = _tokens(5000, 10)
    _, calls, _ = _read(
        _record("r1", PARENT),
        _count(PARENT, PARENT),
        _record("c1", small),
        _record("r2", CHILD),
        _count(CHILD, BOTH),
    )
    assert [call.usage["input"] for call in calls] == [100_000, 5000, 10_000]


def test_a_recorded_call_keeps_the_words_that_follow_its_record():
    _, calls, _ = _read(
        _record("r1", PARENT), _event("agent_message", message="done"), _count(PARENT, PARENT)
    )
    assert [call.outputs["text"] for call in calls] == ["done"]


def test_a_full_context_window_marker_is_no_call_and_resets_the_counter():
    full = {"total_tokens": 272_000}
    _, calls, cost = _read(
        _count(PARENT, PARENT), _count({"total_tokens": 5}, full), _count(CHILD, CHILD)
    )
    assert len(calls) == 2 and cost == pytest.approx(1.05 + 0.105)


def test_a_total_that_rises_past_a_stale_last_call_uses_the_difference():
    _, calls, cost = _read(_count(PARENT, PARENT), _count(PARENT, _tokens(300_000, 1500)))
    assert calls[1].usage == {"input": 200_000, "output": 500}
    assert cost == pytest.approx(1.05 + 2.025)


def test_an_unreported_call_before_a_reported_one_is_kept_apart():
    # Together they would pass the long-context threshold that neither call passed.
    big = _tokens(200_000, 1000)
    _, calls, _ = _read(_count(PARENT, PARENT), _count(big, _tokens(450_000, 3000)))
    assert [call.usage["input"] for call in calls] == [100_000, 150_000, 200_000]


def test_a_repeated_total_is_no_call():
    _, calls, _ = _read(_count(PARENT, PARENT), _count(PARENT, PARENT))
    assert len(calls) == 1


def test_usage_from_before_the_file_is_not_billed_and_warns():
    events, calls, _ = _read(_count(CHILD, BOTH))
    assert [call.usage["input"] for call in calls] == [10_000]
    assert _warnings(events) == ["the session's earlier usage is not in this file"]


def _log(**attributes):
    fields = {
        "event.name": "codex.sse_event",
        "event.kind": "response.completed",
        "conversation.id": "c",
        "model": MODEL,
        "input_token_count": 100_000,
        "output_token_count": 1000,
        **attributes,
    }
    listed = [{"key": k, "value": {"stringValue": str(v)}} for k, v in fields.items()]
    record = {"timeUnixNano": "1796119200000000000", "attributes": listed}
    return {"resourceLogs": [{"scopeLogs": [{"logRecords": [record]}]}]}


@pytest.mark.parametrize(
    ("stated", "cost", "warned"), [({"service_tier": "priority"}, 2.10, 0), ({}, 1.05, 1)]
)
def test_telemetry_calls_price_at_their_stated_tier(stated, cost, warned):
    events = otel_log_events(_log(**stated))
    (call,) = price_events(events, effective_at="2026-12-01")
    assert call.cost == pytest.approx(cost)
    assert len(_warnings(events)) == warned


def test_archived_sessions_are_listed_and_compressed_ones_named(tmp_path, monkeypatch, capsys):
    from opentine.commands.import_sessions import resolve, sessions

    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    archived = tmp_path / "archived_sessions" / "rollout-2026-12-01-aaaa.jsonl"
    packed = tmp_path / "sessions" / "2026" / "rollout-2026-12-02-bbbb.jsonl.zst"
    for path in (archived, packed):
        path.parent.mkdir(parents=True)
        path.write_bytes(b"{}\n")
    assert [item.path for item in sessions("codex-session")] == [archived]
    assert resolve("latest", "codex-session").path == archived
    shown = capsys.readouterr().err
    assert "1 compressed Codex session(s) not read" in shown and packed.name in shown
