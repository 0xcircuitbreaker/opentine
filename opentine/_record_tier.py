"""What decides a recorded call's price beside its tokens: tier, address, hosted tools.

A vendor's regional address is still the vendor, at another price. The live adapters
read it from their base URL; a HAR file and ``tine record`` know the host called.
"""

from __future__ import annotations

import re
from typing import Any

from opentine._record_proxy import UPSTREAMS
from opentine.billing import CatalogError, load_catalogs
from opentine.models._anthropic_rules import pricing_tier
from opentine.models._google_billing import google_host, google_service_tier, google_tier
from opentine.models._openai_region import residency_calls, residency_tier
from opentine.models._usage_openai import openai_tool_calls
from opentine.models._vendor_hosts import billed_as, in_region

#: A background response with a completion window ("2h", "8h") bills less than Standard.
#: OpenAI gives these models completion windows, also where the price list has none yet.
_WINDOWED = frozenset(
    {"gpt-6.3-astra", "gpt-6.2-astra", "gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna"}
)
_WINDOW = re.compile(r"[0-9]{1,4}[a-z]{1,8}")


def vendor_of(host: str) -> str | None:
    """The ``tine record`` upstream whose own address *host* is."""
    names = ("openai", "deepseek", "xai")
    return next((name for name in names if billed_as(name, f"https://{host}")[0] == name), None)


def host_tier(record: dict[str, Any], model: str, tier: str | None) -> str | None:
    """*tier* as billed at the host the exchange was sent to."""
    upstream, host = record["upstream"], str(record.get("host") or "")
    if not host:
        return tier
    if upstream == "gemini":
        return google_tier(tier, google_host(host)[1], model)
    region = billed_as(upstream, f"https://{host}")[1] if vendor_of(host) == upstream else None
    if region is None or upstream != "openai":
        return in_region(tier, region)
    try:
        return residency_tier(load_catalogs(), "openai", model, tier)
    except CatalogError:
        return in_region(tier, region)


def _tier(dialect: str, request: dict[str, Any], usage: Any, found: list[dict[str, Any]]) -> Any:
    usage = usage if isinstance(usage, dict) else {}
    if dialect == "gemini":
        return google_service_tier(usage, None)
    if dialect == "anthropic":
        if not usage:
            return None
        if request.get("speed") == "fast":  # a reply that names no speed ran as asked
            usage = {"speed": "fast", **usage}
        return pricing_tier({"usage": usage}, None, request.get("inference_geo"))
    tier = None
    for item in found:
        reply = item["response"] if isinstance(item.get("response"), dict) else item
        tier = reply.get("service_tier") or tier
    tier = None if tier == "auto" else tier  # what was asked, not what ran
    return _delayed(tier, request, _last(found) if found else {})


def _delayed(tier: Any, request: dict[str, Any], reply: dict[str, Any]) -> Any:
    """*tier* of a background response with a completion window, which bills less."""
    for body in (reply, request):
        options = body.get("background_options")
        window = options.get("completion_window") if isinstance(options, dict) else None
        if body.get("background") and isinstance(window, str) and _WINDOW.fullmatch(window):
            return in_region(tier, f"background_{window}")
    return tier


def _window_unstated(request: dict[str, Any], found: list[dict[str, Any]], model: str) -> bool:
    """Whether the exchange only fetched a background response of a model with windows.

    The fetched reply says that it ran in the background, not which window it was given.
    """
    reply = _last(found)
    if reply.get("background") is not True or "background" in request:
        return False
    if isinstance(reply.get("background_options"), dict):
        return False
    try:
        card = load_catalogs().lookup("openai", model)
    except CatalogError:
        return True
    if (model if card is None else card.model) in _WINDOWED:
        return True
    return card is not None and any(
        tier.startswith("background_") for tier in card.service_modifiers
    )


def billed_tier(
    record: dict[str, Any],
    request: dict[str, Any],
    usage: Any,
    found: list[dict[str, Any]],
    model: str,
) -> str | None:
    """The tier one exchange bills at; *found* is its reply, or the events of it."""
    if record["upstream"] == "openai" and found and _window_unstated(request, found, model):
        return "background"  # no card names it, so the price is unknown
    tier = _tier(UPSTREAMS[record["upstream"]][3], request, usage, found)
    named = isinstance(tier, str) and 0 < len(tier) <= 64
    return host_tier(record, model or str(request.get("model") or ""), tier if named else None)


def _searches(found: list[dict[str, Any]]) -> dict[str, int]:
    """The Google searches a Gemini reply was grounded on: Google bills them apart."""
    queries: set[str] = set()
    for chunk in found:
        candidates = chunk.get("candidates")
        for candidate in candidates if isinstance(candidates, list) else []:
            grounding = candidate.get("groundingMetadata") if isinstance(candidate, dict) else None
            asked = grounding.get("webSearchQueries") if isinstance(grounding, dict) else None
            if isinstance(asked, list):
                queries.update(item for item in asked if isinstance(item, str) and item)
    return {"requests:google_search": len(queries)} if queries else {}


def tool_calls(
    dialect: str, request: dict[str, Any], found: list[dict[str, Any]], tier: str | None = None
) -> dict[str, int]:
    """Calls billed beside the tokens (Claude's are in its usage)."""
    if dialect == "gemini":
        return _searches(found)
    if dialect != "openai" or not found:
        return {}
    return residency_calls(openai_tool_calls(_last(found), request), tier)


def _last(found: list[dict[str, Any]]) -> dict[str, Any]:
    """The reply itself, also when it came as events that each hold it so far."""
    replies = [item["response"] for item in found if isinstance(item.get("response"), dict)]
    return replies[-1] if replies else found[-1]


__all__ = ["billed_tier", "tool_calls", "vendor_of"]
