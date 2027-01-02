"""Provider-neutral OpenAI Chat Completions wire adapter."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from opentine.billing import PricingCatalog
from opentine.models._chat_billing import chat_meter
from opentine.models._chat_request import build_messages, build_tools
from opentine.models._chat_stream import ChatStreamMixin
from opentine.models._client import closing_client
from opentine.models._endpoint_security import require_key_transport
from opentine.models._missing_key import missing_key
from opentine.models._provider_meta import model_name, validated_rates
from opentine.models._sdk_headers import openai_headers
from opentine.models._stream_content import chat_content
from opentine.models._terminal import chat_terminal
from opentine.models._usage import value
from opentine.models._vendor_hosts import in_region


class ChatCompletions(ChatStreamMixin):
    """Chat Completions transport with provider-scoped catalog billing."""

    #: Providers whose streams get ``stream_options={"include_usage": True}`` unless the
    #: caller overrides ``include_usage``. Without it an OpenAI-compatible endpoint sends
    #: no usage chunk, so a streamed call yields no token counts and prices as "unknown".
    #:
    #: Membership requires POSITIVE evidence that the provider accepts the field. The
    #: failure modes are not symmetric: a missing entry loses usage and honestly reports
    #: "unknown", while a wrong entry makes every streamed call fail outright — Mistral
    #: answers ``stream_options.include_usage`` with HTTP 422 ``extra_forbidden``, so
    #: assuming OpenAI-compatibility implies support breaks that provider completely.
    #: A deployment whose endpoint does support it can opt in with ``include_usage=True``.
    #: GLM appears twice because it picks its provider string at runtime from whether the
    #: China endpoint is in use.
    _stream_usage_providers = {
        "deepseek",
        "glm",
        "glm-cn",
        "kimi",
        "openai",
        "openai-compatible",
        "qwen",
        "xai",
    }

    def __init__(
        self,
        model: str,
        *,
        provider: str,
        api_key: str = "",
        base_url: str | None = None,
        omit_temperature: bool = False,
        input_cost_per_mtok: float | None = None,
        output_cost_per_mtok: float | None = None,
        rates: dict[str, Any] | None = None,
        catalog: PricingCatalog | None = None,
        service_tier: str | None = None,
        unmetered: bool = False,
        include_usage: bool | None = None,
        allow_insecure: bool = False,
    ):
        # A local server's own default key is a placeholder, not a secret.
        placeholder = api_key == getattr(type(self), "default_key", None)
        require_key_transport(
            base_url, api_key, placeholder=placeholder, allow_insecure=allow_insecure
        )
        self._model = model
        #: Who bills the call, and whose wire format it speaks (a preset behind a proxy).
        self._provider, self._vendor = provider, provider
        self._api_key = api_key
        self._base_url = base_url
        self._omit_temperature = omit_temperature
        legacy = None
        if input_cost_per_mtok is not None or output_cost_per_mtok is not None:
            legacy = {}
            if input_cost_per_mtok is not None:
                legacy["input"] = input_cost_per_mtok
            if output_cost_per_mtok is not None:
                legacy["output"] = output_cost_per_mtok
                legacy["reasoning"] = output_cost_per_mtok
        self._rate_override = validated_rates(
            provider, model, rates if rates is not None else legacy
        )
        self._catalog = catalog
        self._service_tier = service_tier
        self._unmetered = unmetered
        self._include_usage = include_usage

    @property
    def name(self) -> str:
        return self._model

    @property
    def supports_tools(self) -> bool:
        return True

    @property
    def supports_thinking(self) -> bool:
        name = self._model.lower()
        return any(
            item in name
            for item in (
                "reason",
                "thinking",
                "gpt-5",
                "gpt-6",
                "grok-4",
                "kimi-k3",
                "kimi-k2",
                "deepseek-v4",
                "deepseek-flash",
                "glm-5",
                "qwen3",
                "qwen4",
                "mistral",
                "ministral",
            )
        )

    def _get_client(self):
        try:
            import openai
        except ImportError:
            raise ImportError("pip install opentine[openai]") from None
        return openai.AsyncOpenAI(
            api_key=self._client_api_key(),
            base_url=self._base_url,
            max_retries=0,
            # A hosted vendor is never OpenAI: OPENAI_CUSTOM_HEADERS stay home.
            default_headers=openai_headers(openai.Omit(), self._base_url, keep_env=False),
        )

    _region: str | None = None  # a vendor address billed apart from its default one
    #: The variables a hosted preset reads its key from.
    key_env: tuple[str, ...] = ()

    def _client_api_key(self) -> str:
        if not self._api_key and self.key_env:
            raise missing_key(self._vendor, *self.key_env)
        return self._api_key

    _build_tools = staticmethod(build_tools)
    _build_messages = staticmethod(build_messages)

    def _kwargs(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        system: str | None,
        temperature: float,
    ) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "model": self._model,
            "messages": self._build_messages(messages, system),
        }
        if not self._omit_temperature:
            kwargs["temperature"] = temperature
        api_tools = self._build_tools(tools)
        if api_tools:
            kwargs["tools"] = api_tools
        if self._service_tier:
            kwargs["service_tier"] = self._service_tier
        return kwargs

    def _meter(
        self,
        raw_usage: Any,
        service_tier: str | None = None,
        reported_model: str | None = None,
        service_tier_observed: bool | None = None,
    ) -> dict[str, Any]:
        return chat_meter(
            self._provider,
            self._model,
            raw_usage,
            self._catalog,
            self._rate_override,
            service_tier or self._service_tier,
            self._unmetered,
            reported_model,
            service_tier is not None if service_tier_observed is None else service_tier_observed,
            self._service_tier,
            self._vendor,
        )

    def _billing_tier(self, messages: list[dict[str, Any]], reported: str | None) -> str | None:
        del messages
        return in_region(reported or self._service_tier, self._region)

    async def _complete(
        self,
        client: Any,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        system: str | None = None,
        temperature: float = 0.0,
    ) -> dict[str, Any]:
        kwargs = self._kwargs(messages, tools, system, temperature)
        response = await client.chat.completions.create(**kwargs)
        choices = value(response, "choices", []) or []
        choice = choices[0] if choices else None
        result = chat_content(value(choice, "message"))
        chat_terminal(result, value(choice, "finish_reason") if choice else "empty_choices")
        # Mistral reports the applied tier inside usage rather than beside it.
        observed_tier = value(response, "service_tier") or value(
            value(response, "usage"), "service_tier"
        )
        tier = self._billing_tier(kwargs["messages"], observed_tier)
        reported_model = value(response, "model")
        result.update(
            self._meter(
                value(response, "usage"),
                tier,
                reported_model,
                observed_tier not in (None, ""),
            )
        )
        if normalized_model := model_name(reported_model):
            result["model"] = normalized_model
        return result

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        system: str | None = None,
        temperature: float = 0.0,
    ) -> dict[str, Any]:
        async with closing_client(self._get_client()) as client:
            return await self._complete(client, messages, tools, system, temperature)

    async def stream(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        system: str | None = None,
        temperature: float = 0.0,
    ) -> AsyncIterator[dict[str, Any]]:
        async with closing_client(self._get_client()) as client:
            async for event in self._stream(client, messages, tools, system, temperature):
                yield event
