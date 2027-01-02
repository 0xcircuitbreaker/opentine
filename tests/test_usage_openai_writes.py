"""OpenAI usage: write lifetimes, cached media, residency hosts, downgraded tiers."""

from __future__ import annotations

import json
from datetime import date
from decimal import Decimal

import pytest

from opentine._record_parse import step_args
from opentine._record_price import reservations
from opentine.billing import PricingCatalog, RateCard, bill
from opentine.models._chat_billing import chat_meter
from opentine.models._usage import openai_missing_usage, openai_usage
from opentine.models.openai import OpenAI

SOL = {"input": "2", "output": "10", "reasoning": "10", "cache_read": "0.1",
       "cache_write_5m": "2.5", "cache_write_1h": "5"}  # fmt: skip


def _card(provider: str, model: str, rates: dict[str, str], **fields) -> RateCard:
    priced = {name: Decimal(rate) for name, rate in rates.items()}
    return RateCard(id=f"test:{model}", provider=provider, model=model, rates=priced, **fields)


def _catalog(*cards: RateCard) -> PricingCatalog:
    return PricingCatalog("test", hash="sha256:test", cards=cards)


CATALOG = _catalog(
    _card("openai", "gpt-6.1-sol", SOL, service_modifiers={"regional": Decimal("1.1")}),
    _card(
        "openai",
        "gpt-6.1-terra",
        SOL,
        effective_from=date(2026, 11, 3),
        service_modifiers={"fast": Decimal("2"), "ultrafast": Decimal("4")},
    ),
    _card("openai", "gpt-4.1", SOL, effective_from=date(2026, 11, 3)),
    _card("openai", "research-preview", SOL, effective_from=date(2025, 1, 1)),
)
WRITES = {
    "input_tokens": 12_000,
    "input_tokens_details": {
        "cached_tokens": 4_000,
        "cache_write_tokens": 7_000,
        "cache_write_tokens_details": {"ttl_30m_tokens": 3_000, "ttl_12h_tokens": 4_000},
    },
    "output_tokens": 1_000,
    "total_tokens": 13_000,
}


def test_twelve_hour_writes_are_read_apart_and_priced_at_their_own_rate():
    usage = openai_usage(WRITES)
    assert (usage.cache_write_5m, usage.cache_write_1h, usage.input) == (3_000, 4_000, 1_000)
    result = bill("openai", "gpt-6.1-sol", usage, catalog=CATALOG)
    assert result.amount_usd == Decimal("0.0399")
    record = {
        "upstream": "openai",
        "path": "/v1/responses",
        "request": b"{}",
        "response": json.dumps({"model": "gpt-6.1-sol", "usage": WRITES}).encode(),
        "content_type": "application/json",
        "status": 200,
    }
    assert step_args(record)["usage"]["cache_write_1h"] == 4_000


@pytest.mark.parametrize(
    ("details", "expected"),
    [
        ({"cache_write_tokens": 9, "cache_write_tokens_details": {"ttl_12h_tokens": 4}}, (5, 4)),
        ({"cache_write_tokens_details": {"ttl_30m_tokens": 2, "ttl_12h_tokens": 4}}, (2, 4)),
        ({"cache_write_tokens": 9, "cache_write_tokens_details": None}, (9, 0)),
    ],
)
def test_a_write_total_and_its_split_always_cover_every_token(details, expected):
    raw = {"prompt_tokens": 20, "completion_tokens": 1, "prompt_tokens_details": details}
    usage = openai_usage(raw)
    assert (usage.cache_write_5m, usage.cache_write_1h) == expected
    assert openai_missing_usage(raw, require_cache_write=True) == ()


def test_cached_audio_and_images_keep_their_own_cache_rate():
    usage = openai_usage(
        {
            "input_tokens": 1_000,
            "output_tokens": 10,
            "input_tokens_details": {
                "cached_tokens": 600,
                "audio_tokens": 500,
                "image_tokens": 100,
                "cached_tokens_details": {"audio_tokens": 400, "image_tokens": 50},
            },
        }
    )
    assert usage.cache_read == 150
    assert usage.extra == {
        "input_audio": 100,
        "input_image": 50,
        "cache_read_audio": 400,
        "cache_read_image": 50,
    }
    assert usage.input == 250 and usage.total == 1_010


def _regional(model: str, tier: str | None = None) -> dict:
    adapter = OpenAI(
        model,
        api_key="k",
        base_url="https://eu.api.openai.com/v1",
        catalog=CATALOG,
        service_tier=tier,
    )
    usage = {"input_tokens": 1_000_000, "output_tokens": 0}
    usage["input_tokens_details"] = {"cache_write_tokens": 0}
    response = {"model": model, "usage": usage, "service_tier": tier or "default"}
    return adapter._responses.meter(response)["billing"]


def test_a_residency_host_without_a_stated_surcharge_is_unknown_for_a_new_model():
    assert Decimal(_regional("gpt-6.1-sol")["amount_usd"]) == Decimal("2.2")
    new = _regional("gpt-6.1-terra")
    assert (new["status"], new["calculation"]["service_tier"]) == ("unknown", "regional")
    assert _regional("gpt-6.1-terra", "fast")["status"] == "unknown"


@pytest.mark.parametrize("model", ["gpt-4.1", "research-preview"])
def test_a_residency_host_bills_a_model_older_than_the_surcharge_as_listed(model):
    assert Decimal(_regional(model)["amount_usd"]) == Decimal("2")


@pytest.mark.parametrize("tier", ["fast", "ultrafast"])
def test_a_paid_speed_the_reply_does_not_name_is_unknown(tier):
    adapter = OpenAI("gpt-6.1-terra", api_key="k", catalog=CATALOG, service_tier=tier)
    usage = {"input_tokens": 1_000_000, "output_tokens": 0}
    usage["input_tokens_details"] = {"cache_write_tokens": 0}
    response = {"model": "gpt-6.1-terra", "usage": usage}
    silent = adapter._responses.meter(response)
    assert (silent["billing"]["status"], silent["cost"]) == ("unknown", 0)
    assert any("may fall back" in warning for warning in silent["billing"]["warnings"])
    downgraded = adapter._responses.meter({**response, "service_tier": "default"})
    assert downgraded["cost"] == pytest.approx(2.0)


def _mistral(total: int | None) -> dict:
    raw = {
        "prompt_tokens": 100,
        "completion_tokens": 10,
        "prompt_tokens_details": {"audio_tokens": 375},
    }
    if total is not None:
        raw["total_tokens"] = total
    return chat_meter("mistral", "voxtral", raw, _catalog(), None, None, False, None)["usage"]


def test_mistral_audio_is_counted_beside_the_prompt():
    for total in (485, None):
        assert _mistral(total) == {"input": 100, "output": 10, "input_audio": 375, "total": 485}


def test_a_mistral_total_that_already_holds_the_audio_is_believed():
    assert _mistral(110) == {"output": 10, "input_audio": 100, "total": 110}


def test_a_reservation_covers_the_twelve_hour_write_a_request_asks_for():
    usage = {"input": 10, "output": 1}
    asked = json.dumps({"prompt_cache_options": {"ttl": "12h"}}).encode()
    assert {"cache_write_1h": 10, "output": 1} in reservations("openai", asked, usage)
    assert all("cache_write_1h" not in found for found in reservations("openai", b"{}", usage))
