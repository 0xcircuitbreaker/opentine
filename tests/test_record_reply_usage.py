"""``tine record``: what one recorded exchange says it used, and at which tier."""

from __future__ import annotations

import json

import pytest

from opentine._pricing_pass import price_run
from opentine._record_parse import step_args
from opentine.graph import Run, StepKind

WHEN = "2026-12-01"
MILLION = 1_000_000


def _exchange(upstream, request, *replies, sse=False):
    """One recorded exchange; a stream's events keep their names, as on the wire."""
    if sse:
        raw = "".join(
            f"event: {event['type']}\ndata: {json.dumps(event, ensure_ascii=False)}\n\n"
            for event in replies
        ).encode()
    else:
        raw = json.dumps(replies[0]).encode()
    return {
        "upstream": upstream,
        "path": "/v1/x",
        "status": 200,
        "content_type": "text/event-stream" if sse else "application/json",
        "request": json.dumps(request).encode(),
        "response": raw,
    }


def _cost(args):
    run = Run()
    run.add_step(StepKind.model, **args)
    priced = price_run(run, effective_at=WHEN)
    assert set(priced.status_counts) == {"complete"}
    return priced.total_cost


SOL = {"model": "gpt-6.1-sol"}
TOKENS = {
    "input_tokens": 200_000,
    "output_tokens": 1000,
    "input_tokens_details": {"cached_tokens": 50_000, "cache_write_tokens": 100_000},
    "output_tokens_details": {"reasoning_tokens": 400},
}


@pytest.mark.parametrize("last", ["completed", "incomplete"])
def test_a_streamed_response_keeps_its_model_text_usage_and_tier(last):
    first = {**SOL, "service_tier": "auto", "usage": None}
    final = {**SOL, "status": last, "service_tier": "priority", "usage": TOKENS}
    args = step_args(
        _exchange(
            "openai",
            {**SOL, "stream": True},
            {"type": "response.created", "response": first},
            {"type": "response.output_text.delta", "delta": "one\u2028"},
            {"type": "response.output_text.delta", "delta": "two"},
            {"type": f"response.{last}", "response": final},
            sse=True,
        )
    )
    assert args["model_info"] == "gpt-6.1-sol" and args["outputs"]["text"] == "one\u2028two"
    assert args["inputs"]["service_tier"] == "priority"
    usage = {k: v for k, v in args["usage"].items() if k != "total"}
    assert usage == {
        "input": 50_000,
        "output": 600,
        "cache_read": 50_000,
        "cache_write_5m": 100_000,
        "reasoning": 400,
    }


def test_the_text_of_a_whole_response_is_kept():
    output = [{"type": "message", "content": [{"type": "output_text", "text": "hello"}]}]
    args = step_args(_exchange("openai", SOL, {**SOL, "output": output}))
    assert args["outputs"]["text"] == "hello"


@pytest.mark.parametrize(
    ("asked", "ran", "times"), [(None, "priority", 2), ("priority", "default", 1)]
)
def test_a_call_is_priced_at_the_tier_that_served_it(asked, ran, times):
    request = {**SOL, **({"service_tier": asked} if asked else {})}
    usage = {"input_tokens": 200_000, "output_tokens": 0}
    reply = {**SOL, "service_tier": ran, "usage": usage}
    args = step_args(_exchange("openai", request, reply))
    plain = step_args(_exchange("openai", SOL, {**SOL, "usage": usage}))
    assert _cost(args) == pytest.approx(times * _cost(plain))
    assert args["inputs"].get("requested_service_tier") == asked


@pytest.mark.parametrize(
    ("usage", "cost"), [({}, 4.0), ({"speed": "fast"}, 8.0), ({"inference_geo": "us"}, 4.4)]
)
def test_claude_speed_and_region_set_the_price(usage, cost):
    opus = {"model": "claude-opus-5-5"}
    reply = {**opus, "usage": {"input_tokens": MILLION, "output_tokens": 0, **usage}}
    assert _cost(step_args(_exchange("anthropic", opus, reply))) == pytest.approx(cost)


def test_a_streamed_claude_reply_keeps_the_speed_it_started_with():
    opus = {"model": "claude-opus-5-5"}
    start = {"input_tokens": MILLION, "output_tokens": 1, "speed": "fast"}
    end = {"input_tokens": None, "output_tokens": 0, "speed": None}
    args = step_args(
        _exchange(
            "anthropic",
            opus,
            {"type": "message_start", "message": {**opus, "usage": start}},
            {"type": "message_delta", "usage": end},
            {"type": "message_stop"},
            sse=True,
        )
    )
    assert _cost(args) == pytest.approx(8.0)


def _grok(total, completion, reasoning):
    usage = {
        "prompt_tokens": 37,
        "completion_tokens": completion,
        "total_tokens": total,
        "completion_tokens_details": {"reasoning_tokens": reasoning},
    }
    reply = {"model": "grok-4.7", "usage": usage}
    args = step_args(_exchange("xai", {"model": "grok-4.7"}, reply))
    return args["usage"]["input"], args["usage"]["output"], args["usage"]["reasoning"]


def test_grok_reasoning_beside_or_inside_the_completion():
    assert _grok(1315, 530, 748) == (37, 530, 748)
    assert _grok(37 + 530, 530, 30) == (37, 500, 30)
