"""What a failed call, a broken stream and a judge call record about their cost."""

from __future__ import annotations

import asyncio
from decimal import Decimal
from types import SimpleNamespace

import httpx
import pytest

from opentine import Run, _eval_judge, _judge_label
from opentine._pricing_pass import price_run
from opentine.billing import PricingCatalog, RateCard
from opentine.models._compat_hosted import Groq
from opentine.models.anthropic import Anthropic
from opentine.models.google import Google
from opentine.models.ollama import Ollama
from opentine.models.openai import OpenAI
from opentine.runtime import Agent

RATES = {"input": Decimal(1), "output": Decimal(2)}
CATALOG = PricingCatalog(
    "t",
    hash="sha256:t",
    cards=tuple(
        RateCard(id=f"{name}:m", provider=name, model="m", rates=RATES)
        for name in ("openai", "anthropic", "google", "groq")
    ),
)


class Broke(Exception):
    """A dropped connection."""


class Refused(Exception):
    def __init__(self, status: int, text: str = "refused"):
        super().__init__(text)
        self.status_code = status


def _from(cause: Exception) -> Exception:
    error = RuntimeError("Connection error.")
    error.__cause__ = cause
    return error


def _agent_step(model, exc):
    async def fail(*_, **__):
        raise exc

    model.complete = fail
    run = Run(id="failed", model_info="m")
    with pytest.raises(type(exc)):
        asyncio.run(Agent(model)._invoke(run, [{"role": "user", "content": "x"}], {}))
    (step,) = run.steps
    return run, step


@pytest.mark.parametrize(
    "exc",
    [
        httpx.ReadTimeout("slow"),
        _from(httpx.RemoteProtocolError("closed")),
        Refused(408),
        Refused(499),
        Refused(503),
        Refused(400, "{'code': 'content_filter'}"),
        ValueError("provider usage.input_tokens must be a non-negative safe integer"),
    ],
    ids=lambda exc: f"{type(exc).__name__}-{getattr(exc, 'status_code', '')}",
)
def test_a_call_that_failed_after_it_was_sent_has_an_unknown_cost(exc):
    run, step = _agent_step(Groq("m", api_key="k", catalog=CATALOG), exc)
    assert (step.provider, step.billing["status"], step.cost) == ("groq", "unknown", 0)
    assert step.billing["amount_usd"] is None
    assert run.manifest["pricing"]["complete"] is False
    priced = price_run(run, catalog=CATALOG)
    assert priced.unknown_steps == 1 and priced.unknown_models == ("m",)


@pytest.mark.parametrize(
    "exc",
    [
        Refused(400),
        Refused(401),
        Refused(429),
        _from(httpx.ConnectError("no route")),
        httpx.ConnectTimeout("no answer"),
        ImportError("pip install opentine[openai]"),
    ],
    ids=lambda exc: f"{type(exc).__name__}-{getattr(exc, 'status_code', '')}",
)
def test_a_refused_or_unsent_call_is_not_billed(exc):
    run, step = _agent_step(Groq("m", api_key="k", catalog=CATALOG), exc)
    assert (step.billing["status"], step.billing["amount_usd"]) == ("complete", "0")
    assert "not billed" in step.billing["warnings"][0]
    assert run.manifest["pricing"]["complete"] is True
    assert price_run(run, catalog=CATALOG).unknown_steps == 0


def test_a_missing_key_is_known_to_be_unsent(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(ValueError, match="no API key") as caught:
        Groq("m")._client_api_key()
    _, step = _agent_step(Groq("m", api_key="k", catalog=CATALOG), caught.value)
    assert step.billing["calculation"]["not_billed"] == "the request was never sent"


def test_a_failed_local_call_stays_unmetered():
    _, step = _agent_step(Ollama("qwen3:8b"), httpx.ReadTimeout("slow"))
    assert (step.provider, step.billing["status"]) == ("ollama", "unmetered")


# --- streams ------------------------------------------------------------------ #


async def _items(items, exc=None):
    for item in items:
        yield item
    if exc is not None:
        raise exc


def _read(model, exc=None):
    async def collect():
        events = []
        try:
            async for event in model.stream([{"role": "user", "content": "x"}]):
                events.append(event)
        except Broke as broke:
            assert broke is exc
            return events, broke
        return events, None

    return asyncio.run(collect())


def _client(**surfaces):
    async def close():
        return None

    return SimpleNamespace(close=close, **surfaces)


def _answer(make):
    async def create(**_):
        return make()

    return create


def _chat(items, exc):
    model = Groq("m", api_key="k", catalog=CATALOG)
    create = _answer(lambda: _items(items, exc))
    model._get_client = lambda: _client(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create))
    )
    return model


def _responses(items, exc):
    model = OpenAI("m", api_key="k", catalog=CATALOG)
    create = _answer(lambda: _items(items, exc))
    model._get_client = lambda: _client(responses=SimpleNamespace(create=create))
    return model


def _anthropic(items, exc, final=None):
    class Stream:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        def __aiter__(self):
            return _items(items, exc)

        async def get_final_message(self):
            return final

    model = Anthropic("m", api_key="k", catalog=CATALOG)
    model._get_client = lambda: _client(messages=SimpleNamespace(stream=lambda **_: Stream()))
    return model


def _google(items, exc):
    model = Google("m", api_key="k", catalog=CATALOG)
    model._request = lambda *_: ([], None)
    create = _answer(lambda: _items(items, exc))
    models = SimpleNamespace(generate_content_stream=create)
    model._get_client = lambda: _client(aio=SimpleNamespace(models=models))
    return model


CHAT = [
    {
        "model": "m",
        "choices": [{"delta": {"content": "hi"}}],
        "usage": {"prompt_tokens": 1_000_000, "completion_tokens": 1},
    }
]
CLAUDE = [
    {
        "type": "message_start",
        "message": {"model": "m", "usage": {"input_tokens": 1_000_000, "output_tokens": 1}},
    },
    {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "hi"}},
    {"type": "message_delta", "usage": {"output_tokens": 500_000, "input_tokens": None}},
]
GEMINI = [
    {
        "candidates": [{"content": {"parts": [{"text": "hi"}]}}],
        "usage_metadata": {"prompt_token_count": 1_000_000, "candidates_token_count": 1},
    }
]


@pytest.mark.parametrize(
    ("make", "items", "cost"),
    [(_chat, CHAT, 1.000002), (_anthropic, CLAUDE, 2.0), (_google, GEMINI, 1.000002)],
    ids=["chat", "anthropic", "google"],
)
def test_a_broken_stream_keeps_the_usage_it_reported(make, items, cost):
    exc = Broke("dropped")
    events, broke = _read(make(items, exc), exc)
    (usage,) = [event for event in events if event["type"] == "usage"]
    assert usage is events[-1]
    assert usage["billing"]["status"] == "partial" and usage["billing"]["amount_usd"] is None
    assert usage["cost"] == pytest.approx(cost)
    kept = broke.opentine_response
    assert (kept["text"], kept["usage"]) == ("hi", usage["usage"])
    _, step = _agent_step(Groq("m", api_key="k", catalog=CATALOG), broke)
    assert step.cost == pytest.approx(cost) and step.billing["status"] == "partial"


@pytest.mark.parametrize("make", [_chat, _responses, _anthropic, _google])
def test_a_stream_that_broke_before_any_usage_is_unknown(make):
    exc = Broke("dropped")
    events, _ = _read(make([], exc), exc)
    (usage,) = events
    assert (usage["type"], usage["billing"]["status"], usage["cost"]) == ("usage", "unknown", 0)


def test_a_responses_stream_emits_one_usage_event():
    usage = {"input_tokens": 1_000_000, "output_tokens": 0}
    done = {"type": "response.completed", "response": {"model": "m", "usage": usage, "output": []}}
    failed = {"type": "error", "error": {"message": "late"}, "usage": usage}
    for items in ([done], [done, done], [done, failed], [failed]):
        events, _ = _read(_responses(items, None))
        assert [event["type"] for event in events] == ["usage", "response"]
        assert events[0]["cost"] == events[1]["cost"] == 1


# --- judges ------------------------------------------------------------------- #


def _judge(monkeypatch, reply=None, exc=None):
    model = Groq("m", api_key="k", catalog=CATALOG)

    async def complete(messages, **_):
        if exc is not None:
            raise exc
        return {"text": reply, "model": "m", **model._meter({
            "prompt_tokens": 1_000_000, "completion_tokens": 0})}  # fmt: skip

    model.complete = complete
    monkeypatch.setattr(_eval_judge, "_model", lambda *_: model)


def _judged(folder):
    (path,) = folder.glob("*.tine")
    run = Run.load(path)
    return run, run.steps[0]


def test_a_score_judge_call_can_be_repriced(tmp_path, monkeypatch):
    _judge(monkeypatch, "fine\nSCORE: 1")
    scorer = _eval_judge.judge_scorer("groq:m", runs_dir=tmp_path)
    scorer({"id": "a", "input": "q"}, "out")
    run, step = _judged(tmp_path)
    assert (run.model_info, step.provider, step.model_info) == ("groq:m", "groq", "m")
    assert scorer.spent == [1.0] and run.manifest["pricing"]["catalog_id"] == "t"
    assert price_run(run, catalog=CATALOG).total_cost == 1.0


def test_a_label_judge_call_records_its_usage_and_cost(tmp_path, monkeypatch):
    _judge(monkeypatch, "LABEL: good")
    judge = _judge_label.label_judge("groq:m", ["good", "bad"], runs_dir=tmp_path)
    assert judge({"id": "a"}, "out")["label"] == "good"
    run, step = _judged(tmp_path)
    assert (step.provider, step.usage["input"], run.total_cost) == ("groq", 1_000_000, 1.0)
    assert price_run(run, catalog=CATALOG).total_cost == 1.0


def test_a_label_judge_that_timed_out_has_an_unknown_cost(tmp_path, monkeypatch):
    _judge(monkeypatch, exc=httpx.ReadTimeout("slow"))
    judge = _judge_label.label_judge("groq:m", ["good", "bad"], runs_dir=tmp_path)
    assert judge({"id": "a"}, "out")["status"] == "error"
    run, step = _judged(tmp_path)
    assert step.billing["status"] == "unknown"
    assert price_run(run, catalog=CATALOG).unknown_steps == 1
