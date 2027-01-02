"""``tine record --budget``: reserve at the dearest tier, settle at the one that ran."""

from __future__ import annotations

import json

import pytest

from opentine._record_price import plausible_tiers
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.test_record_budget import CHAT, apply, env, gate, rows, send, totals  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

MESSAGES = "/anthropic/v1/messages"
MILLION = 1_000_000
OPUS = {"model": "claude-opus-5-5", "max_tokens": 10}
SOL = {"model": "gpt-6.1-sol", "max_tokens": 10}


def _reserved(repo):
    return [
        row["value"]["cost"]["total_cost"]
        for row in rows(repo, "spend")
        if row["value"]["phase"] == "reserve"
    ]


@pytest.mark.parametrize(
    ("usage", "cost"),
    [
        ({"input_tokens": MILLION, "speed": "fast"}, 8.0),
        ({"cache_read_input_tokens": MILLION}, 0.2),
        (
            {
                "cache_creation_input_tokens": MILLION,
                "cache_creation": {"ephemeral_1h_input_tokens": MILLION},
            },
            8.0,
        ),
    ],
)
def test_a_claude_reply_settles_at_its_own_rates(env, usage, cost):  # noqa: F811
    repo, up, proxy = env
    apply(repo, money_usd=100.0)
    reply = {"input_tokens": 0, "output_tokens": 0, **usage}
    up.reply = {"model": OPUS["model"], "usage": reply, "content": []}
    assert send(proxy(gate(repo)), MESSAGES, OPUS)[0] == 200
    assert totals(repo)["money_usd"] == pytest.approx(cost)


@pytest.mark.parametrize(("advisor", "cost"), [("claude-opus-5-5", 4.2), ("no-such-model", 0.2)])
def test_a_claude_reply_settles_with_its_side_passes(env, advisor, cost):  # noqa: F811
    repo, up, proxy = env
    apply(repo, money_usd=100.0)
    passes = [
        {"type": "message", "cache_read_input_tokens": MILLION},
        {"type": "advisor_message", "model": advisor, "input_tokens": MILLION},
    ]
    usage = {"input_tokens": 0, "output_tokens": 0, "cache_read_input_tokens": MILLION}
    up.reply = {"model": OPUS["model"], "usage": {**usage, "iterations": passes}, "content": []}
    assert send(proxy(gate(repo)), MESSAGES, OPUS)[0] == 200
    assert totals(repo)["tokens"] == 2 * MILLION
    assert totals(repo)["money_usd"] == pytest.approx(cost)


@pytest.mark.parametrize(("ran", "cost"), [("priority", 0.8), ("default", 0.4)])
def test_an_openai_reply_settles_at_the_tier_it_names(env, ran, cost):  # noqa: F811
    repo, up, proxy = env
    apply(repo, money_usd=100.0)
    usage = {"prompt_tokens": 200_000, "completion_tokens": 0}
    up.reply = {"model": SOL["model"], "service_tier": ran, "usage": usage, "choices": []}
    assert send(proxy(gate(repo)), CHAT, {**SOL, "service_tier": "priority"})[0] == 200
    assert totals(repo)["money_usd"] == pytest.approx(cost)


def test_a_streamed_response_settles_from_its_last_event(env):  # noqa: F811
    repo, up, proxy = env
    apply(repo, tokens=10_000_000)
    usage = {"input_tokens": 4, "output_tokens": 2}
    # The last event repeats the whole reply, so its name is far from the end.
    final = {"model": SOL["model"], "usage": usage, "instructions": "x" * 70_000}
    event = {"type": "response.completed", "response": final}
    up.sse = b"event: response.completed\ndata: " + json.dumps(event).encode() + b"\n\n"
    body = {"model": SOL["model"], "stream": True, "max_output_tokens": 50}
    assert send(proxy(gate(repo)), "/openai/v1/responses", body)[0] == 200
    assert totals(repo)["tokens"] == 6


def test_a_reservation_covers_the_dearest_way_the_call_can_be_billed(env):  # noqa: F811
    repo, up, proxy = env
    apply(repo, money_usd=100.0)
    server = proxy(gate(repo))
    for tier in ("default", None, "ultrafast"):
        body = {**SOL, "max_tokens": 100_000, "metadata": "x" * 1000}
        body |= {"service_tier": tier} if tier else {}
        assert send(server, CHAT, body)[0] == 200
    standard, unstated, ultrafast = _reserved(repo)
    assert unstated / standard == pytest.approx(2, rel=0.01)  # a project can default to Fast
    assert ultrafast / standard == pytest.approx(6, rel=0.01)


def test_a_reservation_covers_the_cache_write_a_request_asks_for(env):  # noqa: F811
    repo, up, proxy = env
    apply(repo, money_usd=100.0)
    server = proxy(gate(repo))
    body = {**OPUS, "max_tokens": 1, "inference_geo": "global", "system": "x" * 100_000}
    assert send(server, MESSAGES, body)[0] == 200
    cached = {**body, "cache_control": {"type": "ephemeral", "ttl": "1h"}}
    assert send(server, MESSAGES, cached)[0] == 200
    plain, hour = _reserved(repo)
    assert hour / plain == pytest.approx(2, rel=0.01)


@pytest.mark.parametrize(
    ("path", "body"),
    [
        (CHAT, {"model": "gpt-4o", "max_tokens": 1, "service_tier": "ultrafast"}),
        (MESSAGES, {"model": "claude-haiku-4-5", "max_tokens": 1, "speed": "fast"}),
    ],
)
def test_a_tier_without_a_price_is_refused(env, path, body):  # noqa: F811
    repo, up, proxy = env
    apply(repo, money_usd=100.0)
    status, raw = send(proxy(gate(repo)), path, body)
    assert status == 403 and json.loads(raw)["error"]["code"] == "budget.model-unpriced"
    assert up.seen == []


def test_every_request_in_a_batch_has_its_tier_considered():
    batch = {"requests": [{"params": {}}, {"params": {"speed": "fast"}}, {"params": None}, 3]}
    must, may = plausible_tiers("anthropic", "anthropic", batch)
    assert must == (None, "fast") and set(may) == {"us", "fast_us"}
    assert plausible_tiers("gemini", "google", None) == ((None,), ())
