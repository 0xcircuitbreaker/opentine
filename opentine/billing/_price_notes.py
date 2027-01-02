"""The warnings that explain a price: why there is none, or why it may be old."""

from __future__ import annotations

from datetime import date
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from opentine.billing.catalog import PricingCatalog
    from opentine.billing.types import RateCard

#: How the warning for a price past its promised date starts.
PROMISED = "the provider promised this price until "
NO_CARD = "no exact provider/model rate card; price is unknown"

#: Providers a catalog miss can never be a catalog *gap* for: the public catalog
#: deliberately carries no card, so every run against them is unknown until the
#: operator installs a local overlay. Naming the reason turns a bare "price is
#: unknown" — which reads as "opentine is behind on the catalog" — into the one
#: fact the operator can act on. Keyed by the provider string adapters record.
UNPRICED_PROVIDERS: dict[str, str] = {
    "glm-cn": (
        "glm-cn is the GLM China endpoint (open.bigmodel.cn), which the public "
        "catalog does not card: only the international z.ai provider 'glm' is "
        "priced, and its USD rates are deliberately not applied to this endpoint. "
        "Install a local pricing overlay to price these runs."
    ),
}


def ended_on(catalog: PricingCatalog, provider: str, model: str, when: date) -> date | None:
    """The last day *model* had a price, when it had one and has none on *when*."""
    ends = [
        card.effective_until
        for card in catalog.cards
        if card.effective_until is not None
        and card.effective_until < when
        and card.matches(provider, model)
    ]
    return max(ends, default=None)


def ended_note(last: date) -> str:
    return f"this price ended on {last}; run `tine pricing update`"


def past_promise(card: RateCard, when: date) -> str | None:
    """A warning for a run after the last day its price was promised, and never re-read since."""
    try:
        promised = date.fromisoformat(card.metadata["guaranteed_through"])
    except (KeyError, TypeError, ValueError):
        return None
    if when <= promised or (card.verified_at is not None and card.verified_at > promised):
        return None
    return f"{PROMISED}{promised}; it may have changed since (run `tine pricing update`)"


def explained(
    warnings: tuple[str, ...],
    card: RateCard | None,
    catalog: PricingCatalog,
    provider: str,
    model: str,
    when: date,
) -> tuple[str, ...]:
    """*warnings* with the reason a price is missing, or may be out of date."""
    if card is not None:
        note = past_promise(card, when)
        return warnings if note is None else (*warnings, note)
    last = ended_on(catalog, provider, model, when)
    if last is not None:  # had a price: not the same as "no such model"
        kept = tuple(item for item in warnings if item != NO_CARD)
        return (*kept, f"{ended_note(last)}; price is unknown")
    note = UNPRICED_PROVIDERS.get(provider.strip().casefold())
    return warnings if note is None else (*warnings, note)


__all__ = [
    "NO_CARD",
    "PROMISED",
    "UNPRICED_PROVIDERS",
    "ended_note",
    "ended_on",
    "explained",
    "past_promise",
]
