"""What a recorded or imported call bills beside its tokens, and at which tier."""

from __future__ import annotations

import json
from datetime import date
from decimal import Decimal

import pytest

from opentine import _record_tier
from opentine.billing import PricingCatalog, RateCard, Usage, bill, load_catalogs
from opentine.billing.catalog import BUNDLED_CATALOG
from opentine.models._responses import ResponsesTransport
from opentine.models.anthropic import Anthropic
from opentine.trace._import_har import har_events
from opentine.trace._transcript_claude import claude_transcript_events

OPENAI = "https://api.openai.com/v1/responses"
GEMINI = "https://generativelanguage.googleapis.com/v1beta/models/m:generateContent"
TOKENS = {"input_tokens": 100_000, "output_tokens": 100_000}


def _catalog(provider, **fields):
    rates = {"input": Decimal(8), "output": Decimal(40)}
    fields = {"rates": rates, "effective_from": date(2026, 1, 1), **fields}
    card = RateCard(id="c", provider=provider, model="m", **fields)
    return PricingCatalog("t", hash="sha256:t", cards=(card,))


def _har(url, request, reply, mime="application/json"):
    text = reply if isinstance(reply, str) else json.dumps(reply)
    entry = {
        "startedDateTime": "2026-12-01T00:00:00Z",
        "request": {"method": "POST", "url": url, "postData": {"text": json.dumps(request)}},
        "response": {"status": 200, "content": {"mimeType": mime, "text": text}},
    }
    (event,) = har_events(json.dumps({"log": {"entries": [entry]}}))
    return event


def _bill(event, catalog):
    return bill(
        event.provider,
        event.model,
        Usage.from_dict(event.usage),
        catalog=catalog,
        service_tier=event.inputs.get("service_tier"),
    )


SEARCHES = [
    {"type": "web_search_call", "status": "completed", "action": {"type": "search"}},
    {"type": "web_search_call", "status": "completed"},
    {"type": "web_search_call", "status": "completed", "action": {"type": "open_page"}},
    {"type": "web_search_call", "status": "failed", "action": {"type": "search"}},
    {"type": "file_search_call", "status": "completed"},
]


@pytest.mark.parametrize("stream", [False, True])
def test_hosted_tool_calls_are_counted_beside_the_tokens(stream):
    reply = {"model": "m", "usage": TOKENS, "output": SEARCHES}
    if stream:
        item = {"type": "response.output_item.done", "item": SEARCHES[0]}
        done = {"type": "response.completed", "response": reply}
        body = "".join(f"data: {json.dumps(event)}\n\n" for event in (item, done))
        event = _har(OPENAI, {}, body, "text/event-stream")
    else:
        event = _har(OPENAI, {}, reply)
    assert event.usage["requests:web_search"] == 2
    assert event.usage["requests:file_search"] == 1
    result = _bill(event, _catalog("openai"))
    assert (result.status, result.known_subtotal_usd) == ("partial", Decimal("4.8"))
    fees = {"input": Decimal(8), "output": Decimal(40)}
    fees |= {"requests:web_search": Decimal("0.01"), "requests:file_search": Decimal("0.0025")}
    units = {"requests:web_search": "request", "requests:file_search": "request"}
    priced = _bill(event, _catalog("openai", rates=fees, units=units))
    assert (priced.status, priced.amount_usd) == ("complete", Decimal("4.8225"))


@pytest.mark.parametrize(
    ("item", "counted"),
    [
        ({"type": "image_generation_call"}, "requests:image_generation"),
        ({"type": "shell_call"}, "requests:shell"),
        ({"type": "shell_call", "environment": {"type": "container_reference"}}, "requests:shell"),
        ({"type": "shell_call", "environment": {"type": "local"}}, None),
        ({"type": "local_shell_call"}, None),
        ({"type": "function_call"}, None),
    ],
)
def test_images_and_containers_are_billed_beside_the_tokens(item, counted):
    reply = {"model": "m", "usage": TOKENS, "output": [{"status": "completed", **item}]}
    event = _har(OPENAI, {}, reply)
    assert [name for name in event.usage if name.startswith("requests:")] == (
        [counted] if counted else []
    )
    assert _bill(event, _catalog("openai")).status == ("partial" if counted else "complete")


def test_a_tool_fee_on_a_surcharged_host_is_not_stated(monkeypatch):
    rates = {"input": Decimal(8), "output": Decimal(40), "requests:web_search": Decimal("0.01")}
    carded = _catalog(
        "openai",
        rates=rates,
        units={"requests:web_search": "request"},
        service_modifiers={"regional": Decimal("1.1")},
        effective_from=date(2026, 9, 1),
    )
    monkeypatch.setattr(_record_tier, "load_catalogs", lambda: carded)
    reply = {"model": "m", "usage": TOKENS, "output": SEARCHES[:1]}
    assert _bill(_har(OPENAI, {}, reply), carded).status == "complete"
    event = _har("https://eu.api.openai.com/v1/responses", {}, reply)
    result = _bill(event, carded)
    assert (result.status, result.known_subtotal_usd) == ("partial", Decimal("5.28"))
    transport = ResponsesTransport(model="m", catalog=carded, regional=True)
    assert transport.meter(reply)["billing"]["status"] == "partial"


def test_the_live_responses_adapter_counts_the_same_calls():
    transport = ResponsesTransport(model="m", catalog=_catalog("openai"))
    result = transport.meter({"model": "m", "usage": TOKENS, "output": SEARCHES})
    assert result["usage"]["requests:web_search"] == 2
    assert result["billing"]["status"] == "partial"


def test_a_chat_call_that_asks_for_web_search_searched_once():
    url = "https://api.openai.com/v1/chat/completions"
    usage = {"prompt_tokens": 10, "completion_tokens": 5}
    reply = {"model": "m", "usage": usage, "choices": [{"message": {"content": "x"}}]}
    assert _har(url, {"web_search_options": {}}, reply).usage["requests:web_search"] == 1
    assert "requests:web_search" not in _har(url, {}, reply).usage


def test_gemini_grounding_searches_are_counted_once_each():
    usage = {"promptTokenCount": 10, "candidatesTokenCount": 5}
    grounding = {"webSearchQueries": ["one", "two", "one", ""]}
    candidate = {"content": {"parts": [{"text": "x"}]}, "groundingMetadata": grounding}
    reply = {"modelVersion": "m", "usageMetadata": usage, "candidates": [candidate]}
    event = _har(GEMINI, {}, reply)
    assert event.usage["requests:google_search"] == 2
    assert _bill(event, _catalog("google")).status == "partial"


@pytest.mark.parametrize("where", ["request", "reply"])
def test_a_background_call_with_a_completion_window_is_not_standard(where):
    asked = {"background": True, "background_options": {"completion_window": "8h"}}
    reply = {"model": "m", "usage": TOKENS, "service_tier": "default"}
    request = asked if where == "request" else {}
    event = _har(OPENAI, request, reply if where == "request" else {**reply, **asked})
    assert event.inputs["service_tier"] == "background_8h"
    result = _bill(event, _catalog("openai"))
    assert result.status == "unknown" and "background_8h" in result.warnings[0]
    carded = _catalog("openai", service_modifiers={"background_8h": Decimal("0.6")})
    assert _bill(event, carded).amount_usd == Decimal("2.88")
    plain = _har(OPENAI, {"background": True}, reply)
    assert _bill(plain, _catalog("openai")).amount_usd == Decimal("4.8")


def test_a_fetched_background_reply_does_not_say_which_window_it_had(monkeypatch):
    windows = _catalog("openai", service_modifiers={"background_8h": Decimal("0.6")})
    reply = {"model": "m", "usage": TOKENS, "service_tier": "default", "background": True}
    for catalog, status in ((windows, "unknown"), (_catalog("openai"), "complete")):
        monkeypatch.setattr(_record_tier, "load_catalogs", lambda found=catalog: found)
        assert _bill(_har(f"{OPENAI}/resp_1", {}, reply), catalog).status == status
        assert _bill(_har(OPENAI, {"background": True}, reply), catalog).status == "complete"
    monkeypatch.setattr(_record_tier, "load_catalogs", lambda: windows)
    told = {**reply, "background_options": {"completion_window": "8h"}}
    assert _bill(_har(f"{OPENAI}/resp_1", {}, told), windows).amount_usd == Decimal("2.88")


@pytest.mark.parametrize(
    "model", ["gpt-6.3-astra", "gpt-6.2-astra", "gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna"]
)
def test_the_shipped_list_prices_no_fetch_of_a_model_openai_gives_windows(model, monkeypatch):
    shipped = load_catalogs([BUNDLED_CATALOG])
    monkeypatch.setattr(_record_tier, "load_catalogs", lambda: shipped)
    reply = {"model": model, "usage": TOKENS, "service_tier": "default", "background": True}
    fetched = _har(f"{OPENAI}/resp_1", {}, reply)
    assert _bill(fetched, shipped).status == "unknown"
    assert fetched.inputs["service_tier"] == "background"
    other = _har(f"{OPENAI}/resp_1", {}, {**reply, "model": "gpt-6.1-sol"})
    assert _bill(other, shipped).status == "complete"


def test_a_har_call_to_a_regional_host_pays_the_regional_price(monkeypatch):
    carded = _catalog("openai", service_modifiers={"regional": Decimal("1.1")})
    monkeypatch.setattr(_record_tier, "load_catalogs", lambda: carded)
    reply = {"model": "m", "usage": TOKENS, "service_tier": "default"}
    regional = _har("https://us.api.openai.com/v1/responses", {}, reply)
    assert _bill(regional, carded).amount_usd == Decimal("5.28")
    assert _bill(_har(OPENAI, {}, reply), carded).amount_usd == Decimal("4.8")
    grok = _har("https://us.api.x.ai/v1/chat/completions", {}, reply)
    assert (grok.provider, grok.inputs["service_tier"]) == ("xai", "us")
    vertex = "https://us-central1-aiplatform.googleapis.com/v1/x/models/m:generateContent"
    gemini = {"usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5}}
    assert _har(vertex, {}, gemini).inputs["service_tier"] == "regional"
    everywhere = vertex.replace("us-central1-", "")
    for model, tier in (("gemini-3.5-flash", "vertex"), ("gemini-3.8-flash", None)):
        event = _har(everywhere.replace("/m:", f"/{model}:"), {}, {**gemini, "modelVersion": model})
        assert event.inputs.get("service_tier") == tier


def _claude_ways(usage):
    reply = {"model": "m", "content": [], "usage": usage}
    line = {
        "sessionId": "s",
        "timestamp": "2026-12-01T00:00:00Z",
        "type": "assistant",
        "uuid": "u",
        "message": {"id": "m1", **reply},
    }
    catalog = _catalog(
        "anthropic",
        service_modifiers={
            "batch": Decimal("0.5"),
            "us": Decimal("1.1"),
            "batch_us": Decimal("0.55"),
            "fast": Decimal(2),
        },
    )
    (imported,) = claude_transcript_events([line])
    recorded = _har("https://api.anthropic.com/v1/messages", {}, reply)
    live = Anthropic("m", api_key="k", catalog=catalog)._meter(reply)["billing"]
    found = [_bill(event, catalog) for event in (imported, recorded)]
    return {
        (live["status"], live["amount_usd"] and Decimal(live["amount_usd"])),
        *((item.status, item.amount_usd) for item in found),
    }


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"service_tier": "standard"}, ("complete", Decimal("4.8"))),
        ({"service_tier": "batch"}, ("complete", Decimal("2.4"))),
        ({"service_tier": "batch", "inference_geo": "us"}, ("complete", Decimal("2.64"))),
        ({"service_tier": "priority"}, ("unknown", None)),
        ({"service_tier": "standard", "speed": "fast"}, ("complete", Decimal("9.6"))),
        ({"inference_geo": "us"}, ("complete", Decimal("5.28"))),
    ],
)
def test_a_claude_tier_prices_alike_live_recorded_and_imported(fields, expected):
    assert _claude_ways({**TOKENS, **fields}) == {expected}
