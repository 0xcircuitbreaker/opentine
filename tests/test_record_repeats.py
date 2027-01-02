"""A response that a client polls is recorded at every fetch and billed once."""

from __future__ import annotations

import json

import pytest

from opentine import _cost_known
from opentine._pricing_pass import price_events, price_run
from opentine.commands.record import build_run
from opentine.trace._import_har import har_events

HOST = "https://api.openai.com"
USAGE = {"input_tokens": 100_000, "output_tokens": 10_000}
MODEL = "gpt-6.1-sol"


def _reply(name="resp_1", status="completed", **fields):
    usage = USAGE if status == "completed" else None
    return {"id": name, "model": MODEL, "status": status, "usage": usage, **fields}


def _call(reply, name=None, *, path="/v1/responses", tail="", host=HOST):
    """A POST that made *reply*, or with *name* a fetch of the response of that id."""
    return f"{host}{path}{f'/{name}{tail}' if name else ''}", reply, bool(name)


def _har(*calls):
    entries = [
        {
            "startedDateTime": f"2026-12-01T00:00:{second:02d}Z",
            "request": {"method": "GET" if fetch else "POST", "url": url}
            | ({} if fetch else {"postData": {"text": json.dumps({"model": MODEL})}}),
            "response": {
                "status": 200,
                "content": {
                    "mimeType": "text/event-stream" if isinstance(reply, str) else "a/json",
                    "text": reply if isinstance(reply, str) else json.dumps(reply),
                },
            },
        }
        for second, (url, reply, fetch) in enumerate(calls)
    ]
    return har_events(json.dumps({"log": {"entries": entries}}))


def _recorded(*calls):
    """The same exchanges as ``tine record`` captures them, in the order they ended."""
    records = [
        {
            "upstream": "openai",
            "host": url.split("/")[2],
            "path": "/" + url.split("/", 3)[3] + "?stream=false",
            "status": 200,
            "content_type": "text/event-stream" if isinstance(reply, str) else "application/json",
            "request": b"" if fetch else json.dumps({"model": MODEL}).encode(),
            "response": (reply if isinstance(reply, str) else json.dumps(reply)).encode(),
            "started": float(second),
        }
        for second, (url, reply, fetch) in enumerate(calls)
    ]
    return build_run(["x"], records[::-1], 0)


def _billed(*calls):
    """Positions of the billed exchanges, the same for a HAR file and a recording."""
    events, steps = _har(*calls), _recorded(*calls).steps
    assert len(events) == len(steps) == len(calls)  # every exchange is kept
    found = [i for i, event in enumerate(events) if event.kind == "model"]
    assert found == [i for i, step in enumerate(steps) if step.kind == "model"]
    for item in (*events, *steps):
        assert item.kind == "model" or (item.kind == "tool" and not item.usage)
    return found


DONE = _call(_reply(), "resp_1")


def test_three_fetches_of_one_response_cost_one_response():
    once = price_run(_recorded(DONE), effective_at="2026-12-01")
    thrice = price_run(_recorded(DONE, DONE, DONE), effective_at="2026-12-01")
    assert once.total_cost > 0 and thrice.total_cost == once.total_cost
    events = price_events(_har(DONE, DONE, DONE))
    assert [bool(event.cost) for event in events] == [True, False, False]
    assert _cost_known.run_known(_recorded(DONE, DONE, DONE)).calls == 1
    assert events[1].attributes["har.repeat_of"] == "resp_1"
    assert events[1].outputs["status"] == 200


def test_the_reply_with_the_final_usage_is_the_one_billed():
    created = _call(_reply(status="queued"))
    waiting = _call(_reply(status="in_progress"), "resp_1")
    partial = _call(_reply(status="in_progress", usage={"input_tokens": 1}), "resp_1")
    assert _billed(created, waiting, partial, DONE, DONE) == [3]
    assert _billed(_call(_reply()), DONE) == [0]
    assert _billed(
        created, waiting, _call(_reply(status="cancelled"), "resp_1", tail="/cancel")
    ) == [0]
    error = _call({"error": {"message": "busy"}}, "resp_1")
    assert _billed(error, DONE) == [1]


def test_a_streamed_response_and_its_fetch_are_one():
    lines = [{"type": "response.created", "response": _reply(status="in_progress")}]
    lines.append({"type": "response.completed", "response": _reply()})
    cut, whole = ("".join(f"data: {json.dumps(e)}\n\n" for e in lines[:n]) for n in (1, 2))
    assert _billed(_call(whole), DONE) == [0]
    assert _billed(_call(cut), DONE) == [1]


@pytest.mark.parametrize(
    "calls",
    [
        (DONE, _call(_reply("resp_2"), "resp_2")),
        (_call(_reply()), _call(_reply())),  # a server that gives every reply one id
        (_call(_reply(None)), _call(_reply(None))),
        (DONE, _call(_reply(), "resp_1", host="https://us.api.openai.com")),
        (DONE, _call(_reply("resp_2"), "resp_1")),
        (_call(_reply(), "compact"), _call(_reply("resp_2"), "compact")),
        (_call(_reply("m"), path="/v1/chat/completions"), DONE),
    ],
)
def test_different_responses_are_never_merged(calls):
    assert _billed(*calls) == [0, 1]


def test_a_fetch_beside_calls_that_share_its_id():
    made, silent = _call(_reply()), _call(_reply(status="queued"))
    assert _billed(made, made, DONE) == [0, 1]
    assert _billed(silent, silent, DONE, DONE) == [0, 1, 2]


def test_a_stored_chat_completion_that_is_fetched_is_billed_once():
    path = "/v1/chat/completions"
    reply = {"id": "chatcmpl-1", "model": MODEL, "usage": {"prompt_tokens": 9}}
    assert _billed(_call(reply, path=path), _call(reply, "chatcmpl-1", path=path)) == [0]
