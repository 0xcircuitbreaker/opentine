"""One reader for Claude usage: cache writes, server tools, and passes billed on top."""

from __future__ import annotations

import asyncio
import json
from decimal import Decimal
from types import SimpleNamespace

import pytest

from opentine import Run
from opentine._pricing_pass import price_events, price_steps
from opentine._record_parse import call_steps
from opentine.billing import PricingCatalog, RateCard, Usage, bill
from opentine.commands.record import build_run
from opentine.harnesses._claude_stream import ClaudeStream
from opentine.models.anthropic import Anthropic
from opentine.runtime import Agent
from opentine.trace._transcript_claude import claude_transcript_events

WHEN = "2026-12-01"
OPUS = {"input": "4", "output": "20", "reasoning": "20", "cache_read": "0.2",
        "cache_write_5m": "5", "cache_write_1h": "8"}  # fmt: skip
FEE = {"requests:web_search": "0.01"}


def _card(model: str, rates: dict[str, str], **fields) -> RateCard:
    return RateCard(
        id=f"test:{model}",
        provider="anthropic",
        model=model,
        rates={name: Decimal(rate) for name, rate in rates.items()},
        units={"requests": "request"} if "requests:web_search" in rates else {},
        **fields,
    )


CATALOG = PricingCatalog(
    "test",
    hash="sha256:test",
    cards=(
        _card(
            "opus", {**OPUS, **FEE}, service_modifiers={"fast": Decimal(2), "us": Decimal("1.1")}
        ),
        _card("sonnet", {"input": "2", "output": "10", "cache_read": "0.1"}),
    ),
)
COMPACTED = {
    "input_tokens": 23_000,
    "output_tokens": 1_000,
    "iterations": [
        {"type": "compaction", "input_tokens": 180_000, "output_tokens": 3_500},
        {"type": "message", "input_tokens": 23_000, "output_tokens": 1_000},
    ],
}
ADVISED = {
    "input_tokens": 1_760,
    "output_tokens": 531,
    "cache_read_input_tokens": 412,
    "iterations": [
        {"type": "message", "input_tokens": 1_760, "output_tokens": 531},
        {"type": "advisor_message", "model": "opus", "input_tokens": 823, "output_tokens": 1_612},
    ],
}
#: What Claude Code can write for a response it copies after an automatic compaction.
COPY = {
    "input_tokens": 0,
    "output_tokens": 0,
    "cache_read_input_tokens": 0,
    "cache_creation_input_tokens": 0,
    "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 200_000},
    "iterations": ADVISED["iterations"],
}


def _meter(usage: dict, model: str = "opus", **options) -> dict:
    adapter = Anthropic(model, api_key="k", catalog=CATALOG, **options)
    return adapter._meter({"model": model, "usage": usage})


def _line(identifier: str, usage: dict, model: str = "opus") -> dict:
    return {
        "type": "assistant",
        "uuid": f"u-{identifier}-{json.dumps(usage, sort_keys=True)[:40]}",
        "sessionId": "s",
        "timestamp": f"{WHEN}T10:00:00Z",
        "requestId": f"r-{identifier}",
        "message": {
            "id": identifier,
            "model": model,
            "role": "assistant",
            "content": [{"type": "text", "text": "x"}],
            "usage": usage,
        },
    }


def _imported(*lines: dict) -> list:
    return [
        event
        for event in price_events(claude_transcript_events(list(lines)), catalog=CATALOG)
        if event.kind == "model"
    ]


def test_web_searches_are_counted_and_priced_flat():
    usage = {"input_tokens": 1_000_000, "output_tokens": 0}
    usage["server_tool_use"] = {"web_search_requests": 5, "web_fetch_requests": 3}
    plain = _meter(usage)
    assert plain["usage"] == {"input": 1_000_000, "requests:web_search": 5, "total": 1_000_000}
    assert (plain["billing"]["status"], plain["cost"]) == ("complete", pytest.approx(4.05))
    # A speed or region multiplier is for tokens: $8 and $4.40, each with the same $0.05.
    assert _meter({**usage, "speed": "fast"})["cost"] == pytest.approx(8.05)
    assert _meter({**usage, "inference_geo": "us"})["cost"] == pytest.approx(4.45)


def test_a_server_tool_without_a_rate_is_partial():
    searched = {"input_tokens": 10, "output_tokens": 1}
    searched["server_tool_use"] = {"web_search_requests": 1}
    ran = {**searched, "server_tool_use": {"code_execution_requests": 2}}
    for payload in (_meter(searched, "sonnet"), _meter(ran)):
        assert payload["billing"]["status"] == "partial"
        assert payload["billing"]["amount_usd"] is None


def test_an_sdk_usage_object_is_read_like_a_mapping():
    raw = SimpleNamespace(
        input_tokens=10,
        output_tokens=1,
        server_tool_use=SimpleNamespace(web_search_requests=2, web_fetch_requests=0),
        iterations=[SimpleNamespace(type="compaction", input_tokens=7, output_tokens=1)],
    )
    payload = _meter(raw)
    assert payload["usage"]["requests:web_search"] == 2
    assert [call["usage"]["input"] for call in payload["side_calls"]] == [7]


def test_a_modifier_that_names_the_fee_still_applies_to_it():
    card = _card(
        "opus",
        {**OPUS, **FEE},
        service_modifiers={
            "batch": {"input": Decimal("0.5"), "requests:web_search": Decimal("0.5")}
        },
    )
    catalog = PricingCatalog("t", hash="sha256:t", cards=(card,))
    usage = Usage(input=1_000_000, extra={"requests:web_search": 2})
    result = bill("anthropic", "opus", usage, catalog=catalog, service_tier="batch")
    assert result.amount_usd == Decimal("2.01")


def test_a_write_total_above_its_split_keeps_the_remainder():
    usage = {"input_tokens": 0, "output_tokens": 0, "cache_creation_input_tokens": 100_000}
    usage["cache_creation"] = {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 40_000}
    assert _meter(usage)["cost"] == pytest.approx(0.62)
    (event,) = _imported(_line("m1", usage))
    assert event.usage == {"cache_write_5m": 60_000, "cache_write_1h": 40_000}


def test_a_zeroed_copy_bills_nothing():
    (event,) = _imported(_line("copied", COPY))
    assert event.usage == {} and not event.cost
    payload = _meter(COPY)
    assert payload["cost"] == 0 and "side_calls" not in payload


def test_an_on_demand_compaction_has_zero_counters_and_is_still_billed():
    usage = {"input_tokens": 0, "output_tokens": 0, "cache_creation_input_tokens": 0}
    usage["iterations"] = [{"type": "compaction", "input_tokens": 1_000_000, "output_tokens": 0}]
    assert [call["cost"] for call in _meter(usage)["side_calls"]] == [pytest.approx(4.0)]


def test_a_live_compaction_and_advisor_are_metered_beside_the_answer():
    compacted = _meter({**COMPACTED, "speed": "fast"})
    (side,) = compacted["side_calls"]
    assert compacted["cost"] == pytest.approx(2 * 0.112)
    assert (side["kind"], side["model"], side["cost"]) == (
        "compaction",
        "opus",
        pytest.approx(1.58),
    )
    (advisor,) = _meter(ADVISED, "sonnet")["side_calls"]
    assert (advisor["kind"], advisor["model"]) == ("advisor", "opus")
    assert advisor["cost"] == pytest.approx(0.035532)


def test_explicit_rates_never_price_an_advisor_of_another_model():
    usage = {**ADVISED, "iterations": [{**ADVISED["iterations"][1], "model": "other"}]}
    payload = _meter(usage, "sonnet", rates={"input": "1", "output": "1"})
    assert payload["side_calls"][0]["billing"]["status"] == "unknown"


def test_the_runtime_records_each_side_call_as_its_own_step(tmp_path):
    adapter = Anthropic("sonnet", api_key="k", catalog=CATALOG)
    response = {
        "model": "sonnet",
        "stop_reason": "end_turn",
        "content": [{"type": "text", "text": "hi"}],
        "usage": ADVISED,
    }

    class Client:
        messages = SimpleNamespace()

        async def close(self):
            pass

    async def create(**_):
        return response

    Client.messages.create = create
    adapter._get_client = Client
    run = asyncio.run(Agent(adapter).run("go"))
    assert [(step.model_info, step.kind.value) for step in run.steps] == [
        ("opus", "model"),
        ("sonnet", "done"),
    ]
    expected = 0.035532 + (1_760 * 2 + 531 * 10 + 412 * 0.1) / 1e6
    assert run.total_cost == pytest.approx(expected)
    assert price_steps(run.steps, catalog=CATALOG).total_cost == pytest.approx(expected)
    assert run.total_tokens == 1_760 + 531 + 412 + 823 + 1_612
    run.save(tmp_path / "run.tine")
    assert Run.load(tmp_path / "run.tine").total_cost == pytest.approx(expected)


def test_an_import_bills_each_side_call_once_per_response():
    early = {"input_tokens": 1_760, "output_tokens": 531, "cache_read_input_tokens": 412}
    lines = [
        _line("m1", early, "sonnet"),
        _line("m1", ADVISED, "sonnet"),
        _line("m1", ADVISED, "sonnet"),
        _line("m2", {**COMPACTED, "speed": "fast"}),
        _line("m1", ADVISED, "sonnet"),
    ]
    events = _imported(*lines)
    assert [(event.actor, event.model) for event in events] == [
        ("advisor", "opus"),
        ("assistant", "sonnet"),
        ("compaction", "opus"),
        ("assistant", "opus"),
    ]
    assert [event.cost for event in events] == [
        pytest.approx(0.035532),
        pytest.approx(0.0088712),
        pytest.approx(1.58),
        pytest.approx(0.224),
    ]


def test_a_recorded_exchange_keeps_searches_and_side_calls():
    body = {
        "model": "sonnet",
        "content": [{"type": "text", "text": "hi"}],
        "usage": {**ADVISED, "server_tool_use": {"web_search_requests": 1}},
    }
    record = {
        "upstream": "anthropic",
        "path": "/v1/messages",
        "request": b"{}",
        "response": json.dumps(body).encode(),
        "content_type": "application/json",
        "status": 200,
    }
    side, answer = call_steps(record)
    assert (side["model_info"], side["usage"]["output"]) == ("opus", 1_612)
    assert answer["usage"]["requests:web_search"] == 1
    run = build_run(["x"], [record], 0)
    assert run.model_info == "sonnet" and len(run.steps) == 2


def test_claude_codes_per_model_totals_include_searches():
    stream = ClaudeStream(lambda: {})
    steps = stream.step(
        {
            "type": "result",
            "modelUsage": {"opus": {"inputTokens": 5, "outputTokens": 1, "webSearchRequests": 3}},
        }
    )
    assert steps[0].usage == {"output": 1, "input": 5, "requests:web_search": 3}


@pytest.mark.parametrize("bad", [-1, "7", True, 1.5])
def test_a_live_count_is_strict_and_an_imported_one_is_skipped(bad):
    usage = {"input_tokens": 5, "output_tokens": 1, "server_tool_use": {"web_search_requests": bad}}
    with pytest.raises(ValueError, match="web_search_requests"):
        _meter(usage)
    (event,) = _imported(_line("m1", usage))
    assert event.usage["input"] == 5
