"""Metering the passes Anthropic bills beside a response's own tokens."""

from __future__ import annotations

from typing import Any

from opentine._usage_anthropic import side_tier
from opentine.billing import PricingCatalog
from opentine.models._metered import metered_response
from opentine.models._usage import anthropic_side_calls

#: What a stream's ``usage`` event carries out of a full result.
METERED = ("billing", "cost", "provider", "side_calls", "usage")


def metered_side_calls(
    provider: str,
    model: str,
    raw_usage: Any,
    *,
    catalog: PricingCatalog | None,
    rates: dict[str, Any] | None,
    unmetered: bool,
    service_tier: str | None,
) -> list[dict[str, Any]]:
    """Each compaction or advisor pass of a response, metered as the separate call it is.

    They stay beside the response's ``usage`` and ``cost``, not inside them: an advisor
    has its own model, and a long-context rule reads the prompt of one pass.
    """
    metered = []
    for call, usage in anthropic_side_calls(raw_usage):
        ran = model if call.model is None else call.model
        payload = metered_response(
            provider,
            ran,
            usage,
            catalog=catalog,
            # Explicit rates were given for the adapter's own model only.
            rate_override=rates if ran == model else None,
            unmetered=unmetered,
            service_tier=side_tier(call.kind, service_tier),
        )
        metered.append({"kind": call.kind, "model": ran, **payload})
    return metered
