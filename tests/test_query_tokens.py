"""Token and time columns of the query index, whichever tool wrote the usage."""

from __future__ import annotations

import pytest

from opentine.query.rows import run_row, step_row
from opentine.query.values import moment, tokens
from opentine.trace._transcript_claude import claude_transcript_events
from opentine.trace._transcript_usage import anthropic_usage, gemini_usage, inclusive_usage


def _columns(usage, kind="model"):
    return tuple(tokens(usage, kind).values())


@pytest.mark.parametrize(("usage", "want"), [
    # Claude Code: cache counts arrive beside the input, thinking inside the output
    (anthropic_usage({"input_tokens": 3, "output_tokens": 20, "cache_read_input_tokens": 100,
                      "cache_creation_input_tokens": 7,
                      "output_tokens_details": {"thinking_tokens": 5}}), (110, 20, 100, 7)),
    # Codex and ATIF: the input total includes the cached part
    (inclusive_usage(100, 60, 30, 10), (100, 30, 60, 0)),
    # Gemini CLI and Qwen Code: the output leaves the thoughts out
    (gemini_usage(100, 30, 60, 10), (100, 40, 60, 0)),
    # a stored zero is left out of the counters, and is still a zero
    ({"output": 4}, (0, 4, 0, 0)),
    # a provider's own names are taken as written
    ({"input_tokens": 10, "output_tokens": 4}, (10, 4, None, None)),
    ({"prompt_tokens": 9, "completion_tokens": 2}, (9, 2, None, None)),
    ({}, (None, None, None, None)), (None, (None, None, None, None)),
])  # fmt: skip
def test_tokens(usage, want):
    assert _columns(usage) == want


def test_a_subagent_step_does_not_repeat_the_calls_beneath_it():
    assert _columns({"input": 5, "output": 5}, "subagent") == (None,) * 4


def test_a_missing_time_is_null():
    assert [moment(v) for v in (0, 0.0, None, "x", 12)] == [None, None, None, None, 12.0]
    assert step_row("event:x", {"time_unix": 0})["time_unix"] is None
    assert run_row("run:x", {"created_at": 0})["created_at"] is None


def test_a_response_whose_lines_are_split_up_is_billed_once():
    def line(kind, uuid, message):
        return {"type": kind, "uuid": uuid, "sessionId": "s", "message": message,
                "timestamp": "2026-12-01T10:00:00Z"}  # fmt: skip

    usage = {"input_tokens": 10, "output_tokens": 5}
    part = {"id": "m1", "model": "claude-sonnet-4-5", "usage": usage}
    events = claude_transcript_events([
        line("assistant", "a1", {**part, "content": [{"type": "text", "text": "one"}]}),
        line("user", "u1", {"content": "a prompt typed meanwhile"}),
        line("assistant", "a2", {**part, "content": [{"type": "text", "text": "two"}]}),
    ])  # fmt: skip
    rows = [_columns(e.usage, e.kind)[:2] for e in events]
    assert rows == [(10, 5), (None, None)]
