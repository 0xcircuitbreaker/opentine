"""Later copies of one Claude response, and the tier and region it ran at."""

from __future__ import annotations

import json

import pytest

from opentine.trace._transcript_claude import claude_transcript_events


def _call(number, **usage):
    return {
        "sessionId": "s",
        "timestamp": "2026-12-01T00:00:00Z",
        "type": "assistant",
        "uuid": f"m{number}",
        "requestId": f"r{number}",
        "message": {
            "id": f"m{number}",
            "model": "claude-opus-5-5",
            "content": [{"type": "text", "text": "x"}],
            "usage": {"input_tokens": 10, "output_tokens": 5, **usage},
        },
    }


def _user(number, content):
    message = {"role": "user", "content": content}
    return {**_call(number), "type": "user", "uuid": f"u{number}", "message": message}


def _write(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(json.dumps(line).encode() + b"\n" for line in lines))
    return path


@pytest.mark.parametrize("between", ["prompt", "response"])
def test_a_later_copy_with_the_final_count_completes_the_step(between):
    other = _user(1, "more") if between == "prompt" else _call("other")
    events = claude_transcript_events(
        [_call(1, output_tokens=1), other, _call(1, output_tokens=500), _call(1, output_tokens=2)]
    )
    calls = [item for item in events if item.span_id == "message:m1"]
    assert [item.usage["output"] for item in calls] == [500]


def test_a_subagent_copy_with_the_final_count_completes_the_sessions_step(tmp_path):
    source = _write(tmp_path / "s.jsonl", [_user("start", "go"), _call(0)])
    final = _call(0, output_tokens=500, service_tier="batch")
    final["message"]["usage"]["iterations"] = [
        {"type": "compaction", "input_tokens": 7, "output_tokens": 3}
    ]
    _write(tmp_path / "s/subagents/agent-a.jsonl", [final, final])
    events = [item for item in claude_transcript_events(source) if item.kind == "model"]
    assert [item.usage for item in events] == [
        {"input": 10, "output": 500},
        {"input": 7, "output": 3},
    ]
    assert [item.inputs.get("service_tier") for item in events] == ["batch", "batch"]


def test_a_bare_bedrock_id_runs_in_one_region():
    line = _call(1)
    line["message"]["model"] = "anthropic.claude-opus-5-5"
    (event,) = claude_transcript_events([line])
    assert (event.provider, event.inputs["service_tier"]) == ("bedrock", "regional")
    line["message"]["model"] = "global.anthropic.claude-opus-5-5"
    (event,) = claude_transcript_events([line])
    assert (event.provider, event.inputs) == ("bedrock", {})


def test_a_copy_in_another_subagents_file_completes_the_first_ones_step(tmp_path):
    source = _write(tmp_path / "s.jsonl", [_call(0)])
    folder = tmp_path / "s" / "subagents"
    _write(folder / "agent-a.jsonl", [_call(1, output_tokens=1), _call(2)])
    _write(folder / "agent-b.jsonl", [_call(1, output_tokens=900), _call(3)])
    found = {item.span_id: item.usage for item in claude_transcript_events(source)}
    assert found["agent-a/message:m1"]["output"] == 900
    assert "agent-b/message:m1" not in found


@pytest.mark.parametrize(
    "fields",
    [
        {"type": "attachment", "attachment": {"type": "x"}},
        {"type": "system", "subtype": "x"},
        {"type": "progress", "data": {}},
        {"type": "user", "isMeta": True, "message": {"role": "user", "content": "x"}},
    ],
)
def test_lines_that_record_nothing_do_not_split_a_response(fields):
    def part(block):
        line = _call(1)
        return {**line, "message": {**line["message"], "content": [block]}}

    first, second = (
        {"type": "tool_use", "id": f"t{n}", "name": "Bash", "input": {"n": n}} for n in (1, 2)
    )
    results = [
        _user(f"r{n}", [{"type": "tool_result", "tool_use_id": f"t{n}", "content": "ok"}])
        for n in (1, 2)
    ]
    between = {"sessionId": "s", "uuid": "x", "timestamp": "2026-12-01T00:00:00Z", **fields}
    events = claude_transcript_events([part(first), results[0], between, part(second), results[1]])
    assert [item.kind for item in events] == ["model", "tool", "tool"]
    assert [call["id"] for call in events[0].outputs["tool_calls"]] == ["t1", "t2"]
    assert [item.actor for item in events[1:]] == ["Bash", "Bash"]
