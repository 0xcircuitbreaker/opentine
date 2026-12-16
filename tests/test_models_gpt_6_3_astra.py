"""gpt-6.3-astra: routing, reasoning effort pass-through, and the unsigned overlay.

The bundled catalog is signed and not re-signed for this model, so it must stay
unknown there; docs/pricing-overlay-gpt-6.3-astra.json prices it once copied to
the per-user overlay path.
"""

from __future__ import annotations

import shutil
from decimal import Decimal
from pathlib import Path

import pytest

from opentine.billing import Usage, bill, load_catalogs
from opentine.billing.catalog import BUNDLED_CATALOG
from opentine.models._chat import ChatCompletions
from opentine.models._responses import omits_temperature
from opentine.models.openai import OpenAI

OVERLAY = Path(__file__).resolve().parents[1] / "docs" / "pricing-overlay-gpt-6.3-astra.json"
MESSAGES = [{"role": "user", "content": "hi"}]


@pytest.mark.parametrize("native", [True, False])
def test_gpt_6_3_astra_routes_as_a_reasoning_model(native):
    assert omits_temperature("gpt-6.3-astra", native=native)
    assert ChatCompletions("gpt-6.3-astra", provider="openai-compatible").supports_thinking


@pytest.mark.parametrize("effort", ["low", "medium", "high", "xhigh", "max"])
def test_reasoning_effort_reaches_both_openai_wire_shapes(effort):
    model = OpenAI("gpt-6.3-astra", api_key="k", reasoning_effort=effort)
    request = model._responses.kwargs(MESSAGES, None, None, 0.0)
    assert request["reasoning"] == {"effort": effort}
    assert "temperature" not in request
    chat = OpenAI(
        "gpt-6.3-astra", api_key="k", base_url="https://gw.example/v1", reasoning_effort=effort
    )
    assert chat._kwargs(MESSAGES, None, None, 0.0)["reasoning_effort"] == effort


def test_reasoning_effort_is_omitted_by_default_and_unknown_values_refused():
    model = OpenAI("gpt-6.3-astra", api_key="k")
    assert "reasoning" not in model._responses.kwargs(MESSAGES, None, None, 0.0)
    assert "reasoning_effort" not in model._kwargs(MESSAGES, None, None, 0.0)
    with pytest.raises(ValueError, match="reasoning_effort"):
        OpenAI("gpt-6.3-astra", api_key="k", reasoning_effort="extreme")


def test_bundled_catalog_still_verifies_and_does_not_price_gpt_6_3_astra():
    catalog = load_catalogs([BUNDLED_CATALOG])
    assert catalog.signed and catalog.id == f"sha256:{catalog.hash}"
    result = bill("openai", "gpt-6.3-astra", Usage(input=1000, output=1000), catalog=catalog)
    assert result.status == "unknown"


def test_documented_overlay_prices_gpt_6_3_astra_from_the_user_path(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.delenv("TINE_PRICING_CATALOG", raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "opentine").mkdir()
    shutil.copyfile(OVERLAY, tmp_path / "opentine" / "pricing.json")
    catalog = load_catalogs()
    at = {"catalog": catalog, "effective_at": "2026-12-16"}
    short = bill("openai", "gpt-6.3-astra", Usage(input=272_000, output=1_000_000), **at)
    assert short.status == "complete"
    assert short.amount_usd == Decimal("42.176")  # 0.272 * 8 + 1 * 40
    assert short.calculation["context_rules"] == []
    long = bill("openai", "gpt-6.3-astra", Usage(input=273_000, output=1_000_000), **at)
    assert long.amount_usd == Decimal("64.368")  # 0.273 * 16 + 1 * 60, whole request
    assert long.calculation["context_rules"] == ["over-272k"]
    cached = Usage(input=1_000_000, cache_read=1_000_000)
    assert bill("openai", "gpt-6.3-astra", cached, **at).amount_usd == Decimal(
        "16.8"
    )  # $16 + $0.80 long-context cached
    small = Usage(input=100_000, output=100_000)
    assert bill("openai", "gpt-6.3-astra", small, service_tier="batch", **at).amount_usd == (
        Decimal("2.4")
    )
    # Fast mode's price is not published for this model, so it is not guessed.
    assert bill("openai", "gpt-6.3-astra", small, service_tier="fast", **at).status == "unknown"


@pytest.mark.parametrize("effort", ["none", "minimal"])
def test_efforts_gpt_6_3_astra_does_not_list_are_refused_locally(effort):
    with pytest.raises(ValueError, match="reasoning_effort"):
        OpenAI("gpt-6.3-astra", api_key="k", reasoning_effort=effort)


def test_reasoning_effort_is_refused_for_a_non_reasoning_model_on_a_local_endpoint():
    with pytest.raises(ValueError, match="reasoning_effort"):
        OpenAI("gpt-4o", api_key="k", base_url="http://localhost:11434/v1", reasoning_effort="high")
    # A compatible server's own reasoning models still receive it.
    local = OpenAI(
        "qwen3:8b", api_key="k", base_url="http://localhost:11434/v1", reasoning_effort="minimal"
    )
    assert local._kwargs(MESSAGES, None, None, 0.0)["reasoning_effort"] == "minimal"
