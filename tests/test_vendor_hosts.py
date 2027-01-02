"""A vendor's prices apply only to a vendor's own addresses."""

from __future__ import annotations

import asyncio
import json
import re
from datetime import date
from decimal import Decimal
from urllib.parse import urlsplit

import pytest

from opentine._record_parse import step_args
from opentine.billing import PricingCatalog, RateCard, Usage, bill
from opentine.models import _compat_hosted as hosted
from opentine.models._compat_vendors import VENDORS, Bedrock
from opentine.models._google_billing import google_endpoint, google_host, google_meter
from opentine.models._vendor_hosts import HOSTS, billed_as
from opentine.models.anthropic import Anthropic
from opentine.models.google import Google
from opentine.models.media import openai_media, xai_media
from opentine.models.openai import OpenAI, own_address

RATES = {"input": Decimal(1), "output": Decimal(2)}
USAGE = {"prompt_tokens": 1_000_000, "completion_tokens": 0}
CLEARED = ("GLM_REGION", "GLM_API_KEY", "AWS_REGION", "AWS_DEFAULT_REGION", "GEMINI_API_KEY")
PROXY = "https://gateway.example/v1"
PRESETS = (
    hosted.Kimi,
    hosted.DeepSeek,
    hosted.Qwen,
    hosted.GLM,
    hosted.Grok,
    hosted.Groq,
    hosted.Together,
    hosted.Mistral,
    hosted.Ministral,
    hosted.OpenRouter,
    hosted.Hermes,
    *VENDORS,
)


def _catalog(provider: str, model: str = "m", **fields) -> PricingCatalog:
    fields.setdefault("rates", RATES)
    fields.setdefault("effective_from", date(2026, 11, 3))
    card = RateCard(id="c", provider=provider, model=model, **fields)
    return PricingCatalog("t", hash="sha256:t", cards=(card,))


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    import os

    for name in list(os.environ):
        if name.endswith("_BASE_URL") or name in CLEARED or name.startswith("GOOGLE_"):
            monkeypatch.delenv(name)


@pytest.mark.parametrize("preset", PRESETS, ids=lambda cls: cls.__name__)
def test_a_preset_keeps_its_name_at_home_and_loses_its_prices_elsewhere(preset):
    home = preset("m", api_key="k")
    assert home._provider == home._vendor != "openai-compatible"
    assert home._region is None
    away = preset("m", api_key="k", base_url=PROXY, catalog=_catalog(home._provider))
    assert (away._provider, away._vendor) == ("openai-compatible", home._vendor)
    assert away._meter(USAGE)["billing"]["status"] == "unknown"
    priced = preset("m", api_key="k", base_url=PROXY, rates={"input": "3", "output": "4"})
    assert priced._meter(USAGE)["cost"] == 3


@pytest.mark.parametrize(
    "url",
    [
        "https://api.groq.com.evil.example/v1",
        "https://evil.example/api.groq.com",
        "https://api.groq.com@evil.example/v1",
        "http://127.0.0.1:8080/v1",
        "",
    ],
)
def test_a_lookalike_address_is_not_the_vendor(url):
    assert billed_as("groq", url) == ("openai-compatible", None)


@pytest.mark.parametrize(
    ("vendor", "url", "expected"),
    [
        ("qwen", "https://dashscope.aliyuncs.com/compatible-mode/v1", ("qwen-cn", None)),
        ("qwen", "https://ws-1.cn-beijing.maas.aliyuncs.com/v1", ("qwen-cn", None)),
        ("qwen", "https://ws-1.ap-southeast-1.maas.aliyuncs.com/v1", ("qwen", None)),
        ("qwen", "https://ws-1.ap-northeast-1.maas.aliyuncs.com/v1", ("openai-compatible", None)),
        ("kimi", "https://api.moonshot.cn/v1", ("openai-compatible", None)),
        ("glm", "https://open.bigmodel.cn/api/paas/v4", ("glm-cn", None)),
        ("together", "https://us-api.together.ai/v1", ("together", "us")),
        ("together", "https://api.together.ai/v1", ("together", None)),
        ("xai", "https://us.api.x.ai/v1", ("xai", "us")),
        ("xai", "https://us.api.grok.com/v1", ("xai", "us")),
        ("xai", "https://eu-west-1.api.x.ai/v1", ("xai", "regional")),
        ("openai", "https://US.api.openai.com./v1", ("openai", "regional")),
        ("bedrock", "https://bedrock-mantle.eu-west-1.api.aws/v1", ("bedrock", None)),
        (
            "bedrock",
            "https://bedrock-runtime.us-gov-west-1.amazonaws.com/openai/v1",
            ("bedrock-us-gov", None),
        ),
    ],
)
def test_regional_addresses(vendor, url, expected):
    assert billed_as(vendor, url) == expected


def test_a_proxied_preset_keeps_the_vendors_wire_format():
    counts = {"prompt_tokens": 5, "completion_tokens": 2}
    grok = hosted.Grok("m", api_key="k", base_url=PROXY)
    raw = {**counts, "completion_tokens_details": {"reasoning_tokens": 9}}
    assert grok._meter(raw)["usage"]["reasoning"] == 9  # beside the output, not inside it
    mistral = hosted.Mistral("m", api_key="k", base_url=PROXY)
    raw = {**counts, "prompt_tokens_details": {"audio_tokens": 7}}
    assert mistral._meter(raw)["usage"]["total"] == 14
    assert mistral._vendor not in mistral._stream_usage_providers  # it answers HTTP 422
    assert grok._vendor in grok._stream_usage_providers


def test_together_us_host_bills_only_the_models_listed_there():
    def cost(catalog):
        adapter = hosted.Together(
            "m", api_key="k", base_url="https://us-api.together.ai/v1", catalog=catalog
        )
        return adapter._meter(USAGE, adapter._billing_tier([], None))["billing"]

    listed = _catalog("together", service_modifiers={"us": Decimal("1.25")})
    assert Decimal(cost(listed)["amount_usd"]) == Decimal("1.25")
    assert cost(_catalog("together"))["status"] == "unknown"


def test_groq_on_demand_is_its_standard_tier():
    usage = Usage(input=1_000_000)
    plain = bill("groq", "m", usage, catalog=_catalog("groq"), service_tier="on_demand")
    assert (plain.status, plain.amount_usd) == ("complete", Decimal(1))
    assert plain.calculation["service_tier"] == "on_demand"
    named = _catalog("groq", service_modifiers={"on_demand": Decimal(3)})
    tiered = bill("groq", "m", usage, catalog=named, service_tier="on_demand")
    assert tiered.amount_usd == Decimal(3)


def test_anthropic_prices_need_anthropics_address(monkeypatch):
    def billing(**options):
        adapter = Anthropic("m", api_key="k", catalog=_catalog("anthropic"), **options)
        response = {"model": "m", "usage": {"input_tokens": 1_000_000, "output_tokens": 0}}
        return adapter._meter(response)["billing"]["status"]

    assert billing() == billing(base_url="https://api.anthropic.com") == "complete"
    assert billing(base_url=PROXY) == "unknown"
    assert billing(base_url=PROXY, provider="anthropic") == "complete"
    monkeypatch.setenv("ANTHROPIC_BASE_URL", PROXY)
    assert Anthropic("m", api_key="k")._provider == "anthropic-compatible"


def test_gemini_prices_need_googles_address(monkeypatch):
    def metered():
        raw = {"prompt_token_count": 1_000_000, "candidates_token_count": 1}
        return google_meter("m", raw, _catalog("google"), None, None, None)

    assert metered()["provider"] == "google"
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", "https://generativelanguage.googleapis.com")
    assert metered()["billing"]["status"] == "complete"
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", PROXY)
    assert metered()["provider"] == "google-compatible"
    assert metered()["billing"]["status"] == "unknown"


VERTEX = {"GOOGLE_GENAI_USE_VERTEXAI": "true", "GOOGLE_CLOUD_PROJECT": "p"}


@pytest.mark.parametrize(
    ("env", "key", "expected"),
    [
        ({}, "k", ("google", None)),
        ({"GOOGLE_CLOUD_LOCATION": "us-central1"}, "k", ("google", None)),  # not Vertex
        ({**VERTEX, "GOOGLE_CLOUD_LOCATION": "us-central1"}, "", ("google", "regional")),
        ({**VERTEX, "GOOGLE_CLOUD_LOCATION": "eu"}, "", ("google", "regional")),
        ({**VERTEX, "GOOGLE_CLOUD_LOCATION": "global"}, "", ("google", "global")),
        (VERTEX, "", ("google", "global")),
        ({**VERTEX, "GOOGLE_CLOUD_LOCATION": "us-central1"}, "k", ("google", "global")),
        (
            {"GOOGLE_GENAI_USE_ENTERPRISE": "1", "GOOGLE_CLOUD_LOCATION": "us"},
            "k",
            ("google", "global"),
        ),
        ({**VERTEX, "GOOGLE_GEMINI_BASE_URL": PROXY}, "k", ("google-compatible", None)),
        (
            {"GOOGLE_GEMINI_BASE_URL": "https://us-central1-aiplatform.googleapis.com"},
            "k",
            ("google", "regional"),
        ),
        (
            {"GOOGLE_GEMINI_BASE_URL": "https://storage.googleapis.com"},
            "k",
            ("google-compatible", None),
        ),
    ],
)
def test_the_gemini_endpoint_is_the_one_the_sdk_calls(monkeypatch, env, key, expected):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert google_endpoint(key) == expected
    genai = pytest.importorskip("google.genai")
    from google.auth.credentials import AnonymousCredentials

    options = {"api_key": key} if key else {"credentials": AnonymousCredentials()}
    url = genai.Client(**options)._api_client._http_options.base_url
    assert google_host(urlsplit(url).hostname) == expected


def test_gemini_on_a_regional_vertex_endpoint_is_not_the_global_price(monkeypatch):
    def metered(catalog):
        raw = {"prompt_token_count": 1_000_000, "candidates_token_count": 1}
        adapter = Google("m", catalog=catalog)
        return adapter._meter({**raw, "traffic_type": "ON_DEMAND"})["billing"]

    for name, value in {**VERTEX, "GOOGLE_CLOUD_LOCATION": "us-central1"}.items():
        monkeypatch.setenv(name, value)
    assert metered(_catalog("google"))["status"] == "unknown"
    carded = _catalog("google", service_modifiers={"regional": Decimal("1.1")})
    assert metered(carded)["status"] == "complete"
    monkeypatch.setenv("GOOGLE_CLOUD_LOCATION", "global")
    assert metered(_catalog("google"))["status"] == "complete"


@pytest.mark.parametrize(
    ("model", "traffic", "status"),
    [
        ("gemini-3.5-flash", "ON_DEMAND", "unknown"),
        ("gemini-2.5-pro", "ON_DEMAND_PRIORITY", "unknown"),
        ("gemini-3.5-flash-lite", "ON_DEMAND", "complete"),
        ("gemini-3.5-flash-lite", "ON_DEMAND_FLEX", "unknown"),
        ("gemini-3.8-flash", "ON_DEMAND", "complete"),
        ("gemini-3.8-flash", "ON_DEMAND_FLEX", "complete"),
    ],
)
def test_a_model_vertex_prices_apart_is_not_the_gemini_api_price(
    monkeypatch, model, traffic, status
):
    def billed():
        raw = {"prompt_token_count": 1_000_000, "candidates_token_count": 1}
        modifiers = {"flex": Decimal("0.5"), "priority": Decimal("1.8")}
        catalog = _catalog("google", model, service_modifiers=modifiers)
        adapter = Google(model, api_key="k", catalog=catalog)
        return adapter._meter({**raw, "traffic_type": traffic})["billing"]["status"]

    assert billed() == "complete"
    for name, value in VERTEX.items():
        monkeypatch.setenv(name, value)
    assert billed() == status


@pytest.mark.parametrize(
    ("model", "tier", "amount"),
    [
        ("openai.gpt-x", None, "1.1"),
        ("openai.gpt-x", "default", "1.1"),
        ("global.openai.gpt-x", None, "1"),
        ("us.openai.gpt-x", None, "1.1"),
        ("openai.gpt-x", "batch", "0.55"),
        ("global.openai.gpt-x", "batch", "0.5"),
    ],
)
def test_a_bare_bedrock_id_is_billed_in_its_region(model, tier, amount):
    modifiers = {"regional": "1.1", "batch": "0.5", "batch_regional": "0.55"}
    modifiers = {name: Decimal(value) for name, value in modifiers.items()}
    catalog = _catalog("bedrock", "gpt-x", service_modifiers=modifiers)
    url = "https://bedrock-mantle.us-east-1.api.aws/openai/v1"
    adapter = Bedrock(model, api_key="k", base_url=url, catalog=catalog)
    billing = adapter._meter(USAGE, tier, "openai.gpt-x")["billing"]
    assert (billing["status"], Decimal(billing["amount_usd"])) == ("complete", Decimal(amount))


def test_bedrock_without_a_regional_rate_or_in_govcloud():
    catalog = _catalog("bedrock", "gpt-x")
    plain = Bedrock("openai.gpt-x", api_key="k", catalog=catalog)
    assert Decimal(plain._meter(USAGE)["billing"]["amount_usd"]) == 1
    own = Bedrock("openai.gpt-x", api_key="k", catalog=catalog, rates={"input": 3, "output": 4})
    assert own._meter(USAGE)["cost"] == 3
    url = "https://bedrock-runtime.us-gov-west-1.amazonaws.com/openai/v1"
    gov = Bedrock("openai.gpt-x", api_key="k", base_url=url, catalog=catalog)
    assert gov._meter(USAGE)["billing"]["status"] == "unknown"


def test_openais_own_address_spelled_out_is_openai(monkeypatch):
    home = OpenAI(
        "m", api_key="k", base_url="https://api.openai.com/v1", catalog=_catalog("openai")
    )
    assert (home._provider, home._native_responses) == ("openai", True)
    assert home._meter(USAGE)["billing"]["status"] == "complete"
    assert not own_address("http://api.openai.com/v1")
    assert not own_address("https://api.openai.com.evil.example/v1")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://api.openai.com/v1/")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_COMPAT_API_KEY", "other")
    assert OpenAI("m")._api_key == "other"  # what this address read before still works
    monkeypatch.setenv("OPENAI_API_KEY", "own")
    assert (OpenAI("m")._provider, OpenAI("m")._api_key) == ("openai", "own")


@pytest.mark.parametrize("url", ["https://api.openai.com/v1", "https://API.openai.com/v1/"])
def test_media_calls_to_openais_own_address_take_the_same_key_as_chat(monkeypatch, url):
    monkeypatch.setenv("OPENAI_COMPAT_API_KEY", "other")
    monkeypatch.setenv("OPENAI_API_KEY", "own")
    assert openai_media._key(None, url)[1] == OpenAI("m", base_url=url)._api_key == "own"
    monkeypatch.delenv("OPENAI_API_KEY")
    assert openai_media._key(None, url)[1] == OpenAI("m", base_url=url)._api_key == "other"
    with pytest.raises(openai_media.MediaError, match="OPENAI_API_KEY"):
        openai_media._key(None, None)  # no address named: only OpenAI's own key


def test_openai_honours_an_explicit_provider_on_a_gateway():
    assert OpenAI("m", api_key="k", base_url=PROXY)._provider == "openai-compatible"
    assert OpenAI("m", api_key="k", base_url=PROXY, provider="openai")._provider == "openai"


def _media(monkeypatch, url):
    async def post(target, key, **_):
        if target.endswith("/speech"):
            return b"A", "audio/mpeg"
        if target.endswith("/transcriptions"):
            return json.dumps({"usage": {"type": "duration", "seconds": 60}}).encode(), ""
        return json.dumps({"data": [{"b64_json": "QQ=="}]}).encode(), ""

    monkeypatch.setattr(openai_media, "post", post)
    monkeypatch.setattr(xai_media, "post", post)
    units = {"images": "image", "tts_characters": "character", "audio_minutes": "minute"}
    units["images:1024x1024:auto"] = "image"
    rates = dict.fromkeys(units, Decimal(1))
    options = {"api_key": "k", "base_url": url}
    openai, xai = (_catalog(name, rates=rates, units=units) for name in ("openai", "xai"))

    async def calls():
        return [
            await openai_media.generate_image("p", "m", catalog=openai, **options),
            await openai_media.speech("hi", "m", catalog=openai, **options),
            await openai_media.transcribe(b"x", "m", catalog=openai, **options),
            await xai_media.generate_image("p", "m", catalog=xai, **options),
        ]

    return asyncio.run(calls())


def test_media_calls_to_another_host_are_unpriced(monkeypatch):
    for result in _media(monkeypatch, PROXY):
        assert (result.provider, result.billing["status"]) == ("openai-compatible", "unknown")
        assert result.cost == 0


def test_media_calls_to_the_vendor_are_priced_and_a_residency_host_is_not_guessed(monkeypatch):
    image, speech, text, _ = _media(monkeypatch, "https://api.openai.com/v1")
    assert [item.billing["status"] for item in (image, speech, text)] == ["complete"] * 3
    *_, grok = _media(monkeypatch, "https://api.x.ai/v1")
    assert (grok.provider, grok.billing["status"]) == ("xai", "complete")
    regional = _media(monkeypatch, "https://eu.api.openai.com/v1")[0]
    assert (regional.provider, regional.billing["status"]) == ("openai", "unknown")


def test_an_azure_recording_is_priced():
    body = {"model": "m", "usage": USAGE}
    record = {
        "upstream": "azure",
        "path": "/openai/deployments/d/chat/completions",
        "request": b"{}",
        "response": json.dumps(body).encode(),
        "content_type": "application/json",
        "status": 200,
    }
    args = step_args(record)
    usage = Usage.from_dict(args["usage"])
    assert bill(args["provider"], "m", usage, catalog=_catalog("foundry")).amount_usd == 1


def test_every_pattern_is_anchored_text():
    for provider, pattern in HOSTS.items():
        assert isinstance(pattern, re.Pattern), provider
        assert not pattern.fullmatch("gateway.example") and not pattern.fullmatch("")
