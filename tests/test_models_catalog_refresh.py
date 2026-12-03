"""Model catalog refresh (2026-11-30): wire rules for the Nov 2026 releases.

Prices are held until the signed catalog is re-signed (docs/PRICING.md); these
tests pin how the new names route so each works the day it is used.
"""

from __future__ import annotations

import pytest

from opentine.models._anthropic_rules import model_rules
from opentine.models._chat import ChatCompletions
from opentine.models._responses import omits_temperature


@pytest.mark.parametrize("model", ["claude-fable-5-2", "claude-mythos-5-2"])
def test_claude_5_2_thinks_and_drops_sampling(model):
    supports, restricted, explicit_adaptive = model_rules(model)
    assert supports and restricted and not explicit_adaptive


@pytest.mark.parametrize(
    "model",
    [
        "gpt-6.2-astra",
        "gpt-6.2-sol",
        "gpt-6.2-astra-healthcare",
        "gpt-6.2-sol-healthcare",
        "gpt-6-cyber",
        "gpt-6-rosalind",
    ],
)
@pytest.mark.parametrize("native", [True, False])
def test_gpt_6_2_omits_temperature(model, native):
    assert omits_temperature(model, native=native)


@pytest.mark.parametrize("model", ["gpt-6.2-astra", "gpt-6.2-sol", "qwen4-max"])
def test_new_models_think_on_chat_completions(model):
    assert ChatCompletions(model, provider="openai-compatible").supports_thinking


def test_legacy_sampling_models_unchanged():
    assert not omits_temperature("gpt-4.1", native=True)
    assert not model_rules("claude-3-5-haiku")[1]
