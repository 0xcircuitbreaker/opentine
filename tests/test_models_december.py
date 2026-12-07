"""December 2026 model support: wire rules for the late-Nov / early-Dec releases.

Prices are held until the signed catalog is re-signed (docs/PRICING.md); these
tests pin how each new name routes. No test touches the network.
"""

from __future__ import annotations

import pytest

from opentine.models import provider_names, resolve_model
from opentine.models._chat import ChatCompletions
from opentine.models._model_traits import gemini_thinks
from opentine.models._responses import omits_temperature
from opentine.models.google import Google

TINKER = "https://tinker.thinkingmachines.dev/services/tinker-prod/oai/api/v1"


@pytest.mark.parametrize(
    "model",
    ["gpt-6.2-astra-healthcare", "gpt-6.2-sol-healthcare", "gpt-6-cyber", "chat-latest"],
)
def test_new_openai_names_omit_temperature_natively(model):
    assert omits_temperature(model, native=True)


def test_qwen4_open_weight_model_thinks():
    adapter = resolve_model("qwen:qwen4-35b-a3b")
    assert adapter._provider == "qwen" and adapter.supports_thinking


@pytest.mark.parametrize(
    "model", ["gemini-4-carbon", "gemini-4-neon", "gemini-4-hydrogen", "gemini-3.8-flash"]
)
def test_gemini_4_family_thinks(model):
    assert gemini_thinks(model) and Google(model, api_key="k").supports_thinking


@pytest.mark.parametrize("model", ["gemini-omni-1.2-flash", "gemini-2.0-flash", "gemini-1.5-pro"])
def test_non_reasoning_gemini_names_do_not(model):
    assert not gemini_thinks(model)


def test_minimax_m4_routes_to_minimax():
    adapter = resolve_model("minimax:MiniMax-M4")
    assert (adapter._provider, adapter.name) == ("minimax", "MiniMax-M4")


def test_tinker_is_a_hosted_vendor_for_inkling(monkeypatch):
    monkeypatch.delenv("TINKER_BASE_URL", raising=False)
    monkeypatch.setenv("TINKER_API_KEY", "test-key")
    assert "tinker" in provider_names()
    adapter = resolve_model("tinker")
    assert isinstance(adapter, ChatCompletions)
    assert (adapter._provider, adapter._base_url) == ("tinker", TINKER)
    assert adapter.name == "thinkingmachines/Inkling-2-Mini"
    assert adapter._api_key == "test-key"
    assert adapter._include_usage is False


def test_tinker_keeps_colon_variant_ids_intact():
    adapter = resolve_model("tinker:thinkingmachines/Inkling-2-Mini:peft:262144")
    assert adapter.name == "thinkingmachines/Inkling-2-Mini:peft:262144"


def test_tinker_base_url_env_overrides(monkeypatch):
    monkeypatch.setenv("TINKER_BASE_URL", "https://gateway.example/v1")
    assert resolve_model("tinker")._base_url == "https://gateway.example/v1"
