"""Which addresses are a vendor's own, and so bill at that vendor's prices.

A preset pointed at another address (``--base-url``, ``*_BASE_URL``) may be a
proxy, a gateway or a local server. It speaks the vendor's API, but nobody here
knows what it charges: such a call is recorded as ``openai-compatible``, which
has no list price, while the request and reply keep the vendor's wire format.

A vendor's regional address can cost more than its default one. It adds a region
to the billed tier: ``us`` where the card states that price, else ``unknown``.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

COMPATIBLE = "openai-compatible"


def _hosts(*names: str) -> re.Pattern[str]:
    return re.compile("|".join(map(re.escape, names)))


_BEDROCK = (
    r"(?:vpce-[a-z0-9-]+\.)?bedrock-(?:runtime|mantle)(?:-fips)?\.{region}\."
    r"(?:vpce\.)?(?:amazonaws\.com|api\.aws)"
)

#: provider id -> the host names that are its own. A ``region`` group marks an
#: address billed apart from the default one.
HOSTS: dict[str, re.Pattern[str]] = {
    "bedrock": re.compile(_BEDROCK.format(region="(?!us-gov-)[a-z0-9-]+")),
    "bedrock-us-gov": re.compile(_BEDROCK.format(region="us-gov-[a-z0-9-]+")),  # own prices
    "cerebras": _hosts("api.cerebras.ai"),
    "cohere": _hosts("api.cohere.ai", "api.cohere.com"),
    "deepinfra": _hosts("api.deepinfra.com"),
    "deepseek": _hosts("api.deepseek.com"),
    "fireworks": re.compile(r"(?:(?P<region>[a-z0-9-]+)\.)?api\.fireworks\.ai"),
    "glm": _hosts("api.z.ai"),
    # GLM_REGION or the key can pick China's prices for the international host.
    "glm-cn": re.compile(r"(?:[a-z0-9-]+\.)*bigmodel\.cn|api\.z\.ai"),
    "groq": _hosts("api.groq.com"),
    "huggingface": _hosts("router.huggingface.co"),
    "inception": _hosts("api.inceptionlabs.ai"),
    "kimi": _hosts("api.moonshot.ai"),  # api.moonshot.cn bills in CNY
    "meta": _hosts("api.meta.ai"),
    "minimax": _hosts("api.minimax.io"),  # api.minimaxi.com bills in CNY
    "mistral": _hosts("api.mistral.ai"),
    "nous": _hosts("inference-api.nousresearch.com"),
    "nvidia": _hosts("integrate.api.nvidia.com"),
    "openai": re.compile(
        r"(?:(?P<region>us|eu|au|ca|jp|in|sg|kr|gb|ae)\.)?api\.openai\.com",
    ),
    "openrouter": _hosts("openrouter.ai"),
    "qwen": re.compile(
        r"dashscope-intl\.aliyuncs\.com|[a-z0-9-]+\.ap-southeast-1\.maas\.aliyuncs\.com"
    ),
    "qwen-cn": re.compile(r"dashscope\.aliyuncs\.com|[a-z0-9-]+\.cn-beijing\.maas\.aliyuncs\.com"),
    "sambanova": _hosts("api.sambanova.ai"),
    "stepfun": _hosts("api.stepfun.ai"),
    "tinker": _hosts("tinker.thinkingmachines.dev"),
    "together": re.compile(r"(?:(?P<region>[a-z0-9]+)-)?api\.together\.(?:ai|xyz)"),
    "upstage": _hosts("api.upstage.ai"),
    "vercel": _hosts("ai-gateway.vercel.sh"),
    "xai": re.compile(r"(?:(?P<region>[a-z0-9-]+)\.)?api\.(?:x\.ai|grok\.com)"),
    "xiaomi": _hosts("api.xiaomimimo.com"),
}


def billed_as(vendor: str, url: str | None) -> tuple[str, str | None]:
    """``(provider, region)`` a call to *url* through *vendor*'s preset bills as."""
    host = (urlsplit((url or "").strip()).hostname or "").lower().rstrip(".")
    for provider in (vendor, f"{vendor}-cn", f"{vendor}-us-gov"):
        found = HOSTS[provider].fullmatch(host) if provider in HOSTS else None
        if found is not None:
            region = found.groupdict().get("region")
            if region is None:
                return provider, None
            return provider, "us" if region == "us" and vendor != "openai" else "regional"
    return COMPATIBLE, None


def own_address(base_url: str | None) -> bool:
    """OpenAI's default API address, spelled out."""
    parts = urlsplit((base_url or "").strip())
    host = (parts.hostname or "").lower().rstrip(".")
    return parts.scheme == "https" and host == "api.openai.com"


def in_region(tier: str | None, region: str | None) -> str | None:
    """*tier* as billed in *region*: ``us``, ``priority_us``, ``flex_regional``..."""
    if region is None:
        return tier
    return region if tier in (None, "", "default", "standard", "auto") else f"{tier}_{region}"


__all__ = ["COMPATIBLE", "HOSTS", "billed_as", "in_region", "own_address"]
