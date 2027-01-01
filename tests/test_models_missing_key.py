"""A call with no API key stops on this machine and names the variable to set."""

from __future__ import annotations

import asyncio
import sys

import pytest

from opentine import cli
from opentine.models import _hosted, model_class
from opentine.models._compat_local import OpenAICompatible
from opentine.models.openai import OpenAI

MESSAGES = [{"role": "user", "content": "x"}]
KEY_NAMES = {
    "groq": "GROQ_API_KEY",
    "glm": "GLM_API_KEY",
    "kimi": "KIMI_API_KEY or MOONSHOT_API_KEY",
    "bedrock": "AWS_BEARER_TOKEN_BEDROCK",
    "mistral": "MISTRAL_API_KEY",
    "cohere": "COHERE_API_KEY or CO_API_KEY",
}


@pytest.fixture(autouse=True)
def no_keys(monkeypatch):
    """No provider variable set, and any attempt to connect leads nowhere."""
    import os

    for name in list(os.environ):
        if name.endswith(("_API_KEY", "_AUTH_TOKEN", "_BASE_URL")) or name.startswith("AWS_"):
            monkeypatch.delenv(name)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")


@pytest.mark.parametrize(
    "base_url", [None, "https://api.openai.com/v1", "https://eu.api.openai.com/v1"]
)
def test_openai_itself_is_never_called_with_a_made_up_key(base_url, monkeypatch):
    openai = pytest.importorskip("openai")
    monkeypatch.setattr(openai, "AsyncOpenAI", lambda **_: pytest.fail("a client was built"))
    name = "OPENAI_COMPAT_API_KEY" if base_url and "eu." not in base_url else "OPENAI_API_KEY"
    with pytest.raises(ValueError, match=f"no API key for openai: set {name}"):
        asyncio.run(OpenAI(base_url=base_url).complete(MESSAGES))


def test_a_local_preset_key_is_not_sent_to_openai():
    pytest.importorskip("openai")
    url = "https://api.openai.com/v1"
    for adapter in (OpenAICompatible("m", base_url=url), model_class("vllm")(base_url=url)):
        with pytest.raises(ValueError, match="no API key for openai"):
            adapter._get_client()


def test_a_compatible_server_still_needs_no_key(monkeypatch):
    pytest.importorskip("openai")
    url = "http://127.0.0.1:8000/v1"
    assert OpenAI("m", base_url=url)._get_client().api_key == "local"
    assert OpenAICompatible("m", base_url=url)._get_client().api_key == "local"
    monkeypatch.setenv("OPENAI_BASE_URL", url)
    assert OpenAI("m")._get_client().api_key == "local"


@pytest.mark.parametrize("provider", sorted(_hosted()))
def test_a_hosted_preset_names_its_own_variable(provider):
    pytest.importorskip("openai")
    with pytest.raises(ValueError) as caught:
        asyncio.run(model_class(provider)().complete(MESSAGES))
    said = str(caught.value)
    assert "OPENAI" not in said and "--api-key-env NAME" in said
    assert f"set {KEY_NAMES.get(provider, '')}" in said


@pytest.mark.parametrize(
    "provider, names",
    [
        ("openai", "OPENAI_API_KEY"),
        ("anthropic", "ANTHROPIC_API_KEY"),
        ("google", "GOOGLE_API_KEY or GEMINI_API_KEY"),
    ],
)
def test_run_model_says_which_variable_to_set(provider, names, monkeypatch, tmp_path, capsys):
    pytest.importorskip("google.genai" if provider == "google" else provider)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["tine", "run", "--model", provider, "--prompt", "x"])
    with pytest.raises(SystemExit) as stop:
        cli.main()
    shown = capsys.readouterr()
    assert stop.value.code == 1
    assert f"no API key for {provider}: set {names}, or pass --api-key-env NAME" in (
        shown.out + shown.err
    )
