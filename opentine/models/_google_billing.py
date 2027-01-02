"""Google usage completeness and model-aware catalog billing."""

from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import urlsplit

from opentine.billing import PricingCatalog
from opentine.models._metered import metered_response
from opentine.models._usage import google_usage, missing_usage_dimensions, value
from opentine.models._vendor_hosts import in_region


def _tier(value: Any) -> str | None:
    if value is None:
        return None
    normalized = str(value).lower().rsplit(".", 1)[-1].replace("-", "_")
    aliases = {
        "default": "standard",
        "on_demand": "standard",
        "on_demand_flex": "flex",
        "on_demand_priority": "priority",
        # google-genai 2.30: an off-peak discount tier. Priced only by a card that
        # names "offpeak"; otherwise unknown, never billed at the standard rate.
        "on_demand_offpeak": "offpeak",
    }
    return aliases.get(normalized, normalized)


def google_header_tier(response: Any) -> str | None:
    sdk_response = value(response, "sdk_http_response") or value(response, "sdkHttpResponse")
    headers = value(sdk_response, "headers", {}) or {}
    getter = getattr(headers, "get", None)
    if not callable(getter):
        return None
    return _tier(getter("x-gemini-service-tier") or getter("X-Gemini-Service-Tier"))


def google_service_tier(
    raw_usage: Any, configured: str | None, response_tier: str | None = None
) -> str | None:
    reported = response_tier or (
        value(raw_usage, "service_tier")
        or value(raw_usage, "serviceTier")
        or value(raw_usage, "traffic_type")
        or value(raw_usage, "trafficType")
    )
    return _tier(reported) or configured


#: The price cards hold the Gemini API's prices. Vertex AI's global endpoint bills the
#: same, but for the models below; its regional and multi-region endpoints cost more.
_HOST = re.compile(
    r"generativelanguage\.googleapis\.com"
    r"|(?P<vertex>aiplatform\.googleapis\.com)"
    r"|(?P<region>(?:[a-z0-9-]+-aiplatform|aiplatform\.[a-z0-9-]+\.rep)\.googleapis\.com)"
)


def google_host(host: str) -> tuple[str, str | None]:
    """``(provider, region)`` a call to *host* bills as."""
    found = _HOST.fullmatch(host.lower().rstrip("."))
    if found is None:
        return "google-compatible", None
    return "google", "regional" if found["region"] else "global" if found["vertex"] else None


#: Models that Vertex AI's global endpoint prices apart from the Gemini API (both pages
#: read 2027-01-02): at every tier, or at these ones, where cached input differs.
_OWN_PRICE: dict[str, tuple[str, ...]] = {
    "gemini-2.5-flash": (),
    "gemini-2.5-flash-lite": ("flex",),
    "gemini-2.5-pro": (),
    "gemini-3-flash-preview": ("flex",),
    "gemini-3.1-pro-preview": ("flex",),
    "gemini-3.5-flash": (),
    "gemini-3.5-flash-lite": ("flex", "priority"),
}


def google_tier(tier: str | None, region: str | None, *models: str | None) -> str | None:
    """*tier* as billed in *region*; ``vertex`` where a card's price is not Vertex AI's."""
    if region != "global":
        return in_region(tier, region)
    names = {name.rsplit("/", 1)[-1].lower() for name in models if name}
    for tiers in (_OWN_PRICE[name] for name in names & _OWN_PRICE.keys()):
        if not tiers or tier in tiers:
            return in_region(tier, "vertex")
    return tier


def _vertex() -> bool:
    """Whether the environment points google-genai at Vertex AI, by its own rule."""
    for name in ("GOOGLE_GENAI_USE_ENTERPRISE", "GOOGLE_GENAI_USE_VERTEXAI"):
        if name in os.environ:
            return os.environ[name].lower() in ("true", "1")
    return False


def google_endpoint(api_key: str = "") -> tuple[str, str | None]:
    """``(provider, region)`` of the server google-genai calls, from the environment.

    With an API key, Vertex AI runs on its global endpoint; without one, at
    ``GOOGLE_CLOUD_LOCATION``. The SDK reads ``GOOGLE_GEMINI_BASE_URL`` for both: it
    reads ``GOOGLE_VERTEX_BASE_URL`` only when Vertex AI is chosen in code.
    """
    url = os.environ.get("GOOGLE_GEMINI_BASE_URL", "").strip()
    provider, region = google_host(urlsplit(url).hostname or "") if url else ("google", None)
    location = "" if api_key else os.environ.get("GOOGLE_CLOUD_LOCATION", "").strip().lower()
    if provider == "google" and _vertex():
        region = (region or "global") if location in ("", "global") else "regional"
    return provider, region


def google_meter(
    model: str,
    raw_usage: Any,
    catalog: PricingCatalog | None,
    rates: dict[str, Any] | None,
    service_tier: str | None,
    reported_model: str | None,
    api_key: str = "",
) -> dict[str, Any]:
    provider, region = google_endpoint(api_key)
    return metered_response(
        provider,
        model,
        google_usage(raw_usage),
        catalog=catalog,
        rate_override=rates,
        service_tier=google_tier(service_tier, region, model, reported_model),
        usage_reported=raw_usage is not None,
        missing_usage=missing_usage_dimensions(
            raw_usage,
            {
                "input": ("prompt_token_count", "promptTokenCount"),
                "output": ("candidates_token_count", "candidatesTokenCount"),
            },
        ),
        reported_model=reported_model,
    )
