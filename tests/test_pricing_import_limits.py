"""The limits on untrusted input hold for what an import or a recording bills."""

from __future__ import annotations

import json
import time

import pytest

from opentine import cli
from opentine._cost_known import run_known
from opentine._import_fit import fit_run
from opentine.commands.record import build_run
from opentine.core import Run
from opentine.trace._import_har import har_events
from opentine.trace._import_notes import LEFT_OUT, lift_left_out
from opentine.trace._transcript_common import event
from opentine.trace.recorder import MAX_RECORDED_EVENTS

KEY = "sk-proj-FAKE" + "Ab3dE5gH1jK2mN4pQ6rS8tU0"
OPENAI, CLAUDE = "https://api.openai.com/v1", "https://api.anthropic.com/v1"
GEMINI = "https://generativelanguage.googleapis.com/v1beta/models/gemini-3-pro"


def _entry(url, body, second=1, kind="application/json"):
    text = body if isinstance(body, str) else json.dumps(body)
    return {
        "startedDateTime": f"2026-12-01T00:00:{second:02d}Z",
        "request": {"method": "GET", "url": url},
        "response": {"status": 200, "content": {"mimeType": kind, "text": text}},
    }


def _record(path, raw, second=1.0, upstream="openai", kind="application/json"):
    return {"upstream": upstream, "path": path, "request": b"", "response": raw, "status": 200,
            "content_type": kind, "started": second, "duration": 0.1}  # fmt: skip


@pytest.mark.parametrize("wrong", [7, True, {"a": 1}, "x", [7], [[]]])
@pytest.mark.parametrize(
    ("url", "upstream", "field"),
    [
        (f"{OPENAI}/chat/completions", "openai", "choices"),
        (f"{OPENAI}/responses", "openai", "output"),
        (f"{OPENAI}/responses", "openai", "usage"),
        (f"{CLAUDE}/messages", "anthropic", "content"),
        (f"{CLAUDE}/messages", "anthropic", "message"),
        (f"{CLAUDE}/messages", "anthropic", "usage"),
        (f"{GEMINI}:generateContent", "gemini", "candidates"),
        (f"{GEMINI}:generateContent", "gemini", "usageMetadata"),
    ],
)
def test_a_reply_of_the_wrong_shape_is_a_call_of_unknown_cost(url, upstream, field, wrong):
    for value in (wrong, {"usage": wrong}, {"promptTokensDetails": wrong}):
        body = json.dumps({field: value})
        for kind, text in (("application/json", body), ("text/event-stream", f"data: {body}\n")):
            [call] = har_events(json.dumps({"log": {"entries": [_entry(url, text, kind=kind)]}}))
            assert call.kind == "model" and not any(call.usage.values())
            run = build_run(["x"], [_record("/v1/x", text.encode(), 1.0, upstream, kind)], 0)
            assert run_known(run).unknown == 1


@pytest.mark.parametrize("usage", [{"more": 5}, {"input_tokens": None}, {"total": {}}])
@pytest.mark.parametrize("url", [f"{OPENAI}/responses", f"{CLAUDE}/messages"])
def test_usage_without_a_count_is_never_priced_at_zero(tmp_path, url, usage):
    model = "gpt-5.2" if url.startswith(OPENAI) else "claude-opus-4-5"
    for given, state in ((usage, "unknown"), ({"input_tokens": 0, "output_tokens": 0}, "complete")):
        source, saved = tmp_path / "a.har", tmp_path / f"{state}.tine"
        entries = [_entry(url, {"model": model, "usage": given})]
        source.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
        argv = ["import", str(source), "--format", "har", "--price", "--save", str(saved)]
        cli.main(argv)
        assert run_known(Run.load(saved)).status == state


@pytest.mark.parametrize(
    "note",
    [{}, {"calls": None}, {"calls": "x", "warnings": 5}, {"calls": 2, "warnings": [KEY, 5]}, [1]],
)
def test_a_left_out_note_in_a_source_file_is_read_as_untrusted(tmp_path, note):
    row = {
        "kind": "model",
        "timestamp": 1.0,
        "trace_id": "t",
        "span_id": "s",
        "attributes": {LEFT_OUT: {**note, "more": KEY} if isinstance(note, dict) else note},
    }
    source, saved = tmp_path / "trace.jsonl", tmp_path / "a.tine"
    source.write_text(json.dumps(row), encoding="utf-8")
    cli.main(["import", str(source), "--format", "jsonl", "--save", str(saved)])
    kept = Run.load(saved).metadata.get(LEFT_OUT)
    if isinstance(note, dict):
        assert set(kept) == {"calls", "warnings", "trace_id", "of"}
        assert kept["calls"] == (2 if note.get("calls") == 2 else 0)
    assert KEY not in json.dumps(kept)


def test_warnings_of_the_wrong_type_beside_a_note_are_dropped():
    attributes = {LEFT_OUT: {"calls": 1, "warnings": ["w"]}, "opentine.import_warnings": 5}
    [kept], note = lift_left_out([event("model", 1.0, "t", "s", attributes=attributes)])
    assert not kept.attributes and note["warnings"] == ["w"]


def test_subagents_that_wait_for_a_missing_spawner_are_sorted_in_linear_time():
    events = [event("model", 1.0, "t", "root", model="m")]
    for number in range(25_000):
        for name, parent in ((f"b{number}", "agent-gone/x"), (f"c{number}", "root")):
            edge = event("subagent", 1.0, "t", f"agent-{name}/spawn", parent=parent)
            events += [edge, event("model", 2.0, "t", f"agent-{name}/x")]
    started = time.process_time()
    kept = fit_run(events)
    assert time.process_time() - started < 10  # it took 38 s
    assert MAX_RECORDED_EVENTS - 2 < len(kept) <= MAX_RECORDED_EVENTS
    assert not any(item.span_id.startswith("agent-b") for item in kept)


def test_a_key_in_the_address_of_a_repeated_fetch_is_not_stored(tmp_path):
    def reply(status):
        usage = {"input_tokens": 3, "output_tokens": 4}
        return {"id": KEY, "model": "gpt-6.1-sol", "status": status, "usage": usage}

    path, replies = f"/v1/responses/{KEY}", [reply("in_progress"), reply("completed")]
    entries = [_entry(f"{OPENAI}/responses/{KEY}", body, n) for n, body in enumerate(replies)]
    source, saved = tmp_path / "a.har", tmp_path / "har.tine"
    source.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    cli.main(["import", str(source), "--format", "har", "--save", str(saved)])
    raw = [json.dumps(body).encode() for body in replies]
    build_run(["x"], [_record(path, body, n) for n, body in enumerate(raw)], 0).save(
        tmp_path / "record.tine"
    )
    for stored in (saved, tmp_path / "record.tine"):
        steps = Run.load(stored).steps
        assert [step.kind.value for step in steps] == ["tool", "model"]
        assert KEY not in repr(steps) and KEY.encode() not in stored.read_bytes()


def test_a_reply_cut_at_the_capture_limit_has_an_unknown_cost():
    cut = b'{"id":"c","model":"gpt-6.1-sol","choices":['
    assert run_known(build_run(["x"], [_record("/v1/chat/completions", cut)], 0)).unknown == 1
