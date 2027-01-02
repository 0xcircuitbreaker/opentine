"""What a call to an OpenAI data-residency host is billed at.

OpenAI adds 10% on those hosts "for models released on or after March 5, 2026".
A card carries that as its ``regional`` modifier. A plain tier becomes
``regional``; Priority or Flex becomes ``priority_regional`` / ``flex_regional``,
which is priced only where carded and is otherwise ``unknown``.

A card without the modifier says nothing by itself: the model may be older than
the surcharge, or its card may not state it yet. Only a model known to be older
bills its tier unchanged; any other is ``unknown``, never the global price.
"""

from __future__ import annotations

import re
from datetime import date

from opentine.billing import PricingCatalog

_SURCHARGE_FROM = date(2026, 3, 5)
#: Families released before the surcharge. A card's own start date is not enough:
#: some old models were first carded long after they came out.
_OLDER = re.compile(
    r"(?:ft:)?(?:gpt-3\.5|gpt-4(?:o|\.1|\.5)?|chatgpt-4o|gpt-5(?:\.[1-3])?|o[134])(?:[-:].*)?"
)


def _older(catalog: PricingCatalog, provider: str, model: str) -> bool:
    if _OLDER.fullmatch(model.lower()):
        return True
    starts = [card.effective_from for card in catalog.cards if card.matches(provider, model)]
    return any(start is not None and start < _SURCHARGE_FROM for start in starts)


def residency_tier(
    catalog: PricingCatalog, provider: str, model: str, tier: str | None
) -> str | None:
    """*tier* as billed on a data-residency host."""
    card = catalog.lookup(provider, model)
    if card is None:
        return tier
    if not any("regional" in name for name in card.service_modifiers) and _older(
        catalog, provider, model
    ):
        return tier
    if tier in (None, "", "default", "standard", "auto"):
        return "regional"
    return f"{tier}_regional"


def residency_calls(calls: dict[str, int], tier: str | None) -> dict[str, int]:
    """Hosted tool *calls* as billed at *tier*.

    OpenAI does not say whether its 10% covers the fees for hosted tools, so on a
    surcharged host they are counted under a name of their own, which no card prices.
    """
    if not (tier or "").endswith("regional"):
        return calls
    return {f"{name}_regional": count for name, count in calls.items()}
