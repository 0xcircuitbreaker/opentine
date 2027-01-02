"""Hosted OpenAI-compatible adapters with provider-scoped billing."""

from __future__ import annotations

import os
from typing import Any

from opentine.models._chat import ChatCompletions
from opentine.models._compat_auth import glm_jwt
from opentine.models._compat_util import _china_host, _has_cache_control
from opentine.models._vendor_hosts import billed_as


def env_key(name: str) -> str:
    return os.environ.get(name, "")


def _base(
    instance: ChatCompletions,
    model: str,
    provider: str,
    key: str,
    key_env: str,
    url: str,
    kwargs: dict[str, Any],
) -> None:
    instance.key_env = instance.key_env or (key_env,)
    # An explicit ``base_url`` (``tine run --base-url``) replaces the preset's
    # endpoint at construction, so nothing derived from the URL goes stale.
    url = kwargs.pop("base_url", None) or url
    billed, region = billed_as(provider, url)
    ChatCompletions.__init__(
        instance,
        model,
        provider=billed,
        api_key=key or env_key(key_env),
        base_url=url,
        **kwargs,
    )
    instance._vendor, instance._region = provider, region


class Kimi(ChatCompletions):
    key_env = ("KIMI_API_KEY", "MOONSHOT_API_KEY")

    def __init__(self, model: str = "kimi-k3", api_key: str | None = None, **kwargs: Any):
        kwargs.setdefault("omit_temperature", True)
        kwargs.setdefault("include_usage", True)
        key = api_key or env_key("KIMI_API_KEY") or env_key("MOONSHOT_API_KEY")
        _base(
            self,
            model,
            "kimi",
            key,
            "KIMI_API_KEY",
            os.environ.get(
                "KIMI_BASE_URL",
                os.environ.get("MOONSHOT_BASE_URL", "https://api.moonshot.ai/v1"),
            ),
            kwargs,
        )


class DeepSeek(ChatCompletions):
    def __init__(self, model: str = "deepseek-flash", api_key: str | None = None, **kwargs: Any):
        kwargs.setdefault("include_usage", True)
        _base(
            self,
            model,
            "deepseek",
            api_key or "",
            "DEEPSEEK_API_KEY",
            os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com"),
            kwargs,
        )


class Qwen(ChatCompletions):
    def __init__(self, model: str = "qwen3.8-max", api_key: str | None = None, **kwargs: Any):
        _base(
            self,
            model,
            "qwen",
            api_key or "",
            "QWEN_API_KEY",
            os.environ.get(
                "QWEN_BASE_URL", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
            ),
            kwargs,
        )

    def _billing_tier(self, messages: list[dict[str, Any]], reported: str | None) -> str | None:
        tier = reported or self._service_tier
        if not _has_cache_control(messages):
            return tier
        if tier in (None, "", "default", "standard"):
            return "explicit_cache"
        return f"{tier}_explicit_cache"


class GLM(ChatCompletions):
    def __init__(self, model: str = "glm-5.3", api_key: str | None = None, **kwargs: Any):
        kwargs.setdefault("omit_temperature", True)
        raw_key = api_key or env_key("GLM_API_KEY")
        configured_region = os.environ.get("GLM_REGION")
        explicit = kwargs.get("base_url") or os.environ.get("GLM_BASE_URL")
        # The China endpoint (bigmodel.cn) bills in CNY: an explicit URL there is
        # China whatever the key looks like, so it never prices at the USD card.
        china = (
            (configured_region or "").lower() == "china"
            or (configured_region is None and "." in raw_key)
            or _china_host(explicit)
        )
        self._glm_jwt_key = raw_key if china and "." in raw_key else None
        default_url = (
            "https://open.bigmodel.cn/api/paas/v4" if china else "https://api.z.ai/api/paas/v4"
        )
        url = os.environ.get("GLM_BASE_URL", default_url)
        _base(self, model, "glm-cn" if china else "glm", raw_key, "GLM_API_KEY", url, kwargs)

    def _client_api_key(self) -> str:
        return glm_jwt(self._glm_jwt_key) if self._glm_jwt_key else super()._client_api_key()

    _make_jwt = staticmethod(glm_jwt)


ZAI = GLM


class Grok(ChatCompletions):
    def __init__(self, model: str = "grok-4.7", api_key: str | None = None, **kwargs: Any):
        _base(
            self,
            model,
            "xai",
            api_key or "",
            "XAI_API_KEY",
            os.environ.get("XAI_BASE_URL", "https://api.x.ai/v1"),
            kwargs,
        )


class Groq(ChatCompletions):
    def __init__(
        self,
        model: str = "openai/gpt-oss-120b",
        api_key: str | None = None,
        **kwargs: Any,
    ):
        kwargs.setdefault("include_usage", True)
        _base(
            self,
            model,
            "groq",
            api_key or "",
            "GROQ_API_KEY",
            "https://api.groq.com/openai/v1",
            kwargs,
        )


class Together(ChatCompletions):
    def __init__(
        self,
        model: str = "meta-models/Muse-Glimmer-30B",
        api_key: str | None = None,
        **kwargs: Any,
    ):
        _base(
            self,
            model,
            "together",
            api_key or "",
            "TOGETHER_API_KEY",
            "https://api.together.xyz/v1",
            kwargs,
        )


class Mistral(ChatCompletions):
    def __init__(
        self,
        model: str = "mistral-large-2512",
        api_key: str | None = None,
        reasoning_effort: str | None = None,
        **kwargs: Any,
    ):
        allowed = {None, "none", "minimal", "low", "medium", "high", "xhigh"}
        if reasoning_effort not in allowed:
            raise ValueError("unsupported Mistral reasoning_effort")
        self._reasoning_effort = reasoning_effort
        _base(
            self,
            model,
            "mistral",
            api_key or "",
            "MISTRAL_API_KEY",
            "https://api.mistral.ai/v1",
            kwargs,
        )

    def _kwargs(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        request = super()._kwargs(*args, **kwargs)
        if self._reasoning_effort is not None:
            request["reasoning_effort"] = self._reasoning_effort
        return request


class Ministral(Mistral):
    def __init__(
        self, model: str = "ministral-14b-2512", api_key: str | None = None, **kwargs: Any
    ):
        super().__init__(model=model, api_key=api_key, **kwargs)


class OpenRouter(ChatCompletions):
    def __init__(
        self,
        model: str = "openai/gpt-oss-120b",
        api_key: str | None = None,
        **kwargs: Any,
    ):
        # OpenRouter is priced from its own reported `usage.cost` rather than from a
        # rate card (see _openrouter_total), so a stream without a usage chunk has no
        # fallback at all: every streamed call reports status "unknown" and $0.00.
        kwargs.setdefault("include_usage", True)
        _base(
            self,
            model,
            "openrouter",
            api_key or "",
            "OPENROUTER_API_KEY",
            "https://openrouter.ai/api/v1",
            kwargs,
        )


class Hermes(ChatCompletions):
    def __init__(self, model: str = "Hermes-4-70B", api_key: str | None = None, **kwargs: Any):
        _base(
            self,
            model,
            "nous",
            api_key or "",
            "NOUS_API_KEY",
            os.environ.get("NOUS_BASE_URL", "https://inference-api.nousresearch.com/v1"),
            kwargs,
        )
