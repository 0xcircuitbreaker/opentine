"""Decimal billing arithmetic and deterministic card resolution."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any

from opentine.billing._context import billing_context
from opentine.billing._media import resolve_rate
from opentine.billing._price_notes import NO_CARD
from opentine.billing._schedule import window_rates
from opentine.billing.types import BillingResult, RateCard, Usage, billing_moment, decimal


def _calculation_usage(usage: Usage) -> dict[str, Any]:
    values = usage.to_dict(compact=False)
    for name, value in usage.extra.items():
        if isinstance(value, Decimal):
            values[name] = str(value)
    return values


def _threshold_rates(
    card: RateCard, usage: Usage, rates: dict[str, Decimal] | None = None
) -> tuple[dict[str, Decimal], list[str]]:
    rates = dict(rates or card.rates)
    matching = [
        rule
        for rule in card.context_thresholds
        if usage.input_total > int(rule.get("input_tokens", 0))
    ]
    if not matching:
        return rates, []
    # Tiered context pricing: only the highest matching tier applies. Its multipliers
    # replace the base rates rather than compounding across every crossed threshold.
    rule = max(matching, key=lambda item: int(item.get("input_tokens", 0)))
    threshold = int(rule.get("input_tokens", 0))
    for dimension, multiplier in (rule.get("multipliers") or {}).items():
        if dimension in rates:
            rates[dimension] *= decimal(multiplier, "1")
    return rates, [str(rule.get("id") or f"input>{threshold}")]


def _calculate(
    usage: Usage,
    card: RateCard | None,
    *,
    catalog_id: str | None = None,
    catalog_hash: str | None = None,
    effective_at: date | datetime | str | None = None,
    billed_at: date | datetime | str | None = None,
    service_tier: str | None = None,
    catalog_provenance: tuple[dict[str, Any], ...] = (),
) -> BillingResult:
    when, moment = billing_moment(effective_at)
    if billed_at is not None:
        # ``tine pricing reprice --at DATE`` pins the card-selection date while each step
        # keeps its own recorded instant for the time-of-day window.
        moment = billing_moment(billed_at)[1]
    iso_when = when.isoformat()
    calculation: dict[str, Any] = {
        "usage": _calculation_usage(usage),
        "service_tier": service_tier or "standard",
    }
    if card is None:
        return BillingResult(
            "unknown",
            None,
            Decimal("0"),
            catalog_id,
            catalog_hash,
            effective_at=iso_when,
            warnings=(NO_CARD,),
            calculation=calculation,
            catalog_provenance=catalog_provenance,
        )
    if card.unmetered:
        calculation["currency"] = card.currency
        return BillingResult(
            "unmetered",
            Decimal("0"),
            Decimal("0"),
            catalog_id,
            catalog_hash,
            card.id,
            iso_when,
            ("API usage is unmetered; local infrastructure cost may still apply",),
            calculation,
            catalog_provenance,
        )

    reported_tier = str(service_tier) if service_tier not in (None, "") else "standard"
    requested_tier = (
        "standard" if reported_tier in {"default", "standard", "standard_only"} else reported_tier
    )
    known_tiers = card.service_modifiers.keys() | card.service_rates.keys()
    if requested_tier == "on_demand" and requested_tier not in known_tiers:
        requested_tier = "standard"  # Groq's name for its default tier
    calculation["service_tier"] = reported_tier
    if requested_tier != reported_tier:
        calculation["normalized_service_tier"] = requested_tier
    if (
        requested_tier != "standard"
        and requested_tier not in known_tiers
        and not card.metadata.get("override")
    ):
        return BillingResult(
            "unknown",
            None,
            Decimal("0"),
            catalog_id,
            catalog_hash,
            card.id,
            iso_when,
            (f"rate card has no pricing for service tier {reported_tier!r}",),
            calculation,
            catalog_provenance,
        )
    rates = dict(card.rates)
    # Time of day first, then the service tier: an explicitly tiered rate is the
    # more specific statement, and a card with neither is untouched by both.
    window, scheduled = window_rates(card.schedule, moment)
    rates.update(scheduled)
    service_rates = card.service_rates.get(requested_tier, {})
    rates.update(service_rates)
    rates, threshold_rules = _threshold_rates(card, usage, rates)
    raw_modifier = card.service_modifiers.get(requested_tier, Decimal("1"))
    dimensional_modifier = isinstance(raw_modifier, Mapping)
    dimension_modifiers = raw_modifier if dimensional_modifier else {}
    known = Decimal("0")
    missing: list[str] = []
    components: dict[str, str] = {}
    for dimension, raw_count in usage.dimensions().items():
        count = decimal(raw_count)
        if not count:
            continue
        rate, base, divisor = resolve_rate(card, rates, dimension)
        if rate is None:
            missing.append(dimension)
            continue
        if dimensional_modifier:
            modifier = decimal(
                dimension_modifiers.get(dimension, dimension_modifiers.get(base)), "1"
            )
        else:
            # A speed, batch or region multiplier is stated for tokens: a server
            # tool's fee per call is charged as listed.
            modifier = decimal("1" if dimension.startswith("requests:") else raw_modifier, "1")
        amount = count * rate / divisor * modifier * card.currency_to_usd
        known += amount
        components[dimension] = str(amount)

    warnings: list[str] = []
    if not rates:
        warnings.append("rate card has no applicable rates; price is unknown")
    if missing:
        warnings.append("missing rates for usage dimensions: " + ", ".join(sorted(missing)))
    if card.currency != "USD":
        warnings.append(
            f"converted {card.currency} to USD using pinned factor {card.currency_to_usd}"
        )
    calculation.update(
        {
            "rates_per_million": {key: str(value) for key, value in sorted(rates.items())},
            "components_usd": components,
            "context_rules": threshold_rules,
            "service_modifier": {
                key: str(value) for key, value in sorted(dimension_modifiers.items())
            }
            if dimensional_modifier
            else str(raw_modifier),
            "service_rates_per_million": {
                key: str(value) for key, value in sorted(service_rates.items())
            },
            "currency": card.currency,
            "currency_to_usd": str(card.currency_to_usd),
        }
    )
    if card.units or card.same_rate_as:  # /3 cards only: older records unchanged
        calculation["units"] = dict(card.units)
        calculation["same_rate_as"] = dict(card.same_rate_as)
    if card.schedule:
        # Only for scheduled cards: an unscheduled card's calculation record is
        # byte-for-byte what it was before time-of-day pricing existed.
        calculation["schedule_window"] = window or "base"
        calculation["billed_at"] = moment.isoformat() if moment is not None else None
    positive = any(decimal(value) > 0 for value in usage.dimensions().values())
    if not rates:
        status = "unknown"
    elif missing and components:
        status = "partial"
    elif missing or (positive and not components):
        status = "unknown"
    else:
        status = "complete"
    amount = known if status == "complete" else None
    return BillingResult(
        status,
        amount,
        known,
        catalog_id,
        catalog_hash,
        card.id,
        iso_when,
        tuple(warnings),
        calculation,
        catalog_provenance,
    )


def calculate(
    usage: Usage,
    card: RateCard | None,
    *,
    catalog_id: str | None = None,
    catalog_hash: str | None = None,
    effective_at: date | datetime | str | None = None,
    billed_at: date | datetime | str | None = None,
    service_tier: str | None = None,
    catalog_provenance: tuple[dict[str, Any], ...] = (),
) -> BillingResult:
    """Calculate under a fixed context, independent of caller precision or traps.

    ``effective_at`` is the billing moment: its date selects the rate card, and
    its time of day (when it has one) selects the card's schedule window. Pass
    ``billed_at`` only to drive the window from a different instant than the one
    the card was selected on.
    """
    with billing_context():
        return _calculate(
            usage,
            card,
            catalog_id=catalog_id,
            catalog_hash=catalog_hash,
            effective_at=effective_at,
            billed_at=billed_at,
            service_tier=service_tier,
            catalog_provenance=catalog_provenance,
        )


def now_utc() -> datetime:
    """Deprecated since 0.85 (removal in 1.0): use ``datetime.now(UTC)``."""
    import warnings

    warnings.warn("opentine.billing.engine.now_utc is deprecated since 0.85; "
                  "use datetime.now(UTC)", DeprecationWarning, stacklevel=2)  # fmt: skip
    return datetime.now(UTC)
