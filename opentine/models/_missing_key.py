"""One message for a missing API key, and when a placeholder key may stand in.

A local or compatible server often needs no key, but the SDK insists on one, so
those clients carry the word ``local``. A vendor's own API always needs a real
key: with none, the call stops here, before the prompt leaves the machine.
"""

from __future__ import annotations

from typing import Any

from opentine._call_failure import never_sent
from opentine.models._sdk_headers import openai_first_party

#: Adapters whose SDK decides for itself whether a key is needed.
_SDK_KEYS = {
    "Anthropic": ("ANTHROPIC_API_KEY",),
    "Google": ("GOOGLE_API_KEY", "GEMINI_API_KEY"),
}


def missing_key(provider: str, *names: str) -> ValueError:
    """The error for *provider* with no key; *names* are the variables it reads."""
    fix = f"set {' or '.join(names)}, or pass" if names else "pass"
    return never_sent(
        ValueError(f"no API key for {provider}: {fix} --api-key-env NAME (api_key in Python)")
    )


def openai_key(key: str, url: str | None, *names: str, placeholder: str | None = None) -> str:
    """*key*, or ``local`` when there is none; OpenAI's own host gets a real key or nothing.

    *placeholder* is a local preset's default key, which is not a real one either.
    """
    if key and key != placeholder:
        return key
    if not openai_first_party(url):
        return key or "local"
    raise missing_key("openai", *names)


def key_hint(model: Any, exc: BaseException) -> ValueError | None:
    """:func:`missing_key` when *exc* is an SDK's own complaint that no key is set.

    Anthropic's and Google's SDKs can sign in without a key (a profile, Vertex
    AI), so they are left to decide; only their refusal is put in our words.
    """
    names = _SDK_KEYS.get(type(model).__name__, ())
    keyed = getattr(model, "_api_key", None) or getattr(model, "_auth_token", None)
    if not names or keyed or type(exc) not in (TypeError, ValueError):
        return None
    if "api_key" not in str(exc) and "API key" not in str(exc):
        return None
    return missing_key(type(model).__name__.lower(), *names)


__all__ = ["key_hint", "missing_key", "openai_key"]
