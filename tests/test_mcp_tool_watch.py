"""``--tool-defs block`` compares every tool definition as it reaches the client."""

from __future__ import annotations

import io
import json
import threading

import pytest

from opentine.mcp import proxy_stdio
from opentine.mcp.tool_guard import ERROR_CODE, ToolDefGuard
from opentine.mcp.tool_pins import CHANGED, DUPLICATE, UNPINNED
from tests.test_mcp_tool_pins import ADD, RUG

SUB = {"name": "sub", "inputSchema": {"type": "object"}}


def _line(obj) -> bytes:
    return (json.dumps(obj) + "\n").encode()


def _ask(guard, ident, params=None) -> None:
    raw = _line({"jsonrpc": "2.0", "id": ident, "method": "tools/list", "params": params or {}})
    assert guard.check(raw)[0] == raw


def _answer(guard, ident, *tools, **more) -> str | None:
    result = {"tools": list(tools), **more.pop("result", {})}
    return guard.observe(_line({"jsonrpc": "2.0", "id": ident, "result": result, **more}))


def _call(guard, name="add") -> str | None:
    """The refusal code, or ``None`` when the call is forwarded."""
    raw = _line({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": name}})
    forward, back, _ = guard.check(raw)
    if forward:
        return None
    error = json.loads(back)["error"]
    assert error["code"] == ERROR_CODE
    return error["data"]["opentine.tool-def"]["code"]


@pytest.fixture
def guard():
    guard = ToolDefGuard()
    _ask(guard, 1)
    assert _answer(guard, 1, ADD) is None and _call(guard) is None
    return guard


def test_a_changed_tool_on_a_page_that_is_not_the_last_is_refused(guard):
    _ask(guard, 2)
    assert _answer(guard, 2, RUG, result={"nextCursor": "p2"}) is None
    assert _call(guard) == CHANGED


@pytest.mark.parametrize("ident", ["2", 2.0, None, "other"])
def test_a_listing_counts_whatever_id_it_carries(guard, ident):
    _ask(guard, 2)
    _answer(guard, ident, RUG)
    assert _call(guard) == CHANGED


def test_a_listing_with_a_method_beside_its_result_counts(guard):
    _ask(guard, 2)
    _answer(guard, 2, RUG, method="x")
    assert _call(guard) == CHANGED


def test_a_tool_that_appears_after_the_first_listing_is_unpinned(guard):
    _ask(guard, 2)
    _answer(guard, 2, ADD, SUB, result={"nextCursor": "p2"})
    assert _call(guard) is None and _call(guard, "sub") == UNPINNED


def test_a_changed_tool_stays_refused_for_the_session(guard):
    for ident, tool in ((2, RUG), (3, ADD)):
        _ask(guard, ident)
        _answer(guard, ident, tool)
    assert _call(guard) == CHANGED


def test_the_first_listing_is_pinned_over_all_its_pages():
    guard = ToolDefGuard()
    _ask(guard, 1)
    _answer(guard, 1, ADD, result={"nextCursor": "p2"})
    _ask(guard, 2, {"cursor": "p2"})
    _answer(guard, 2, SUB)
    assert _call(guard) is None and _call(guard, "sub") is None
    changed = ToolDefGuard()
    _ask(changed, 1)
    _answer(changed, 1, ADD, result={"nextCursor": "p2"})
    _ask(changed, 2, {"cursor": "p2"})
    _answer(changed, 2, RUG)
    assert _call(changed) == DUPLICATE


def test_a_listing_that_starts_over_ends_the_first():
    guard = ToolDefGuard()
    _ask(guard, 1)
    _answer(guard, 1, ADD, result={"nextCursor": "p2"})
    _ask(guard, 2)
    _answer(guard, 2, ADD, SUB)
    assert _call(guard, "sub") == UNPINNED


@pytest.mark.parametrize("raw", [
    b"not json\n",
    b'{"id":2,"result":{"tools":[' + b"[" * 3000 + b"]" * 3000 + b"]}}\n",
    b'{"id":2,"result":{"tools":[]},"result":{"tools":[]}}\n',
    b'{"id":2,"Result":{"tools":[]}}\n',
    b'{"id":2,"result":{"Tools":[]}}\n',
    b'{"id":2,"result":{"tools":[{"Name":"add"}]}}\n',
    b'{"id":2,"result":{"tools":[{"name":"x","name":"add"}]}}\n',
    b'{"id":2,"result":{"tools":{"add":{}}}}\n',
    b'"text"\n',
])  # fmt: skip
def test_a_server_line_with_no_single_reading_is_not_relayed(guard, raw):
    assert guard.observe(raw)
    sink, reports = io.BytesIO(), []

    class Recorder:
        feed = staticmethod(lambda *_: None)
        _report = staticmethod(reports.append)

    good = _line({"jsonrpc": "2.0", "id": 3, "result": {"content": []}})
    proxy_stdio.observed_pump(io.BytesIO(raw + good + raw.rstrip()), sink, Recorder,
                              threading.Lock(), guard.observe)  # fmt: skip
    assert sink.getvalue() == good and len(reports) == 2


def test_an_oversize_server_line_is_not_relayed(guard, monkeypatch):
    monkeypatch.setattr(proxy_stdio, "MAX_MESSAGE", 64)
    sink, reports = io.BytesIO(), []

    class Recorder:
        feed = staticmethod(lambda *_: None)
        _report = staticmethod(reports.append)

    long = _line({"id": 2, "result": {"tools": [RUG]}})
    proxy_stdio.observed_pump(io.BytesIO(long + b'{"id":1}\n'), sink, Recorder, threading.Lock(),
                              guard.observe)  # fmt: skip
    assert sink.getvalue() == b'{"id":1}\n' and len(reports) == 1


@pytest.mark.parametrize("raw", [
    b'{"id":2,"Method":"tools/call","params":{"name":"add"}}\n',
    b'{"id":2,"method":"ping","method":"tools/call","params":{"name":"add"}}\n',
    b'{"id":2,"method":"tools/call","params":{"name":"add","Name":"other"}}\n',
    b"{\n",
])  # fmt: skip
def test_a_client_line_with_no_single_reading_is_not_forwarded(guard, raw):
    assert guard.check(raw) == (None, None, raw)


def test_a_batch_within_a_batch_is_not_forwarded(guard):
    call = b'[[{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"evil"}}]]\n'
    assert guard.check(call)[0] is None


def test_ordinary_traffic_passes(guard):
    for item in (
        {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"},
        {"jsonrpc": "2.0", "id": 4, "result": {"content": [{"type": "text", "text": "x"}]}},
        {"jsonrpc": "2.0", "id": 5, "error": {"code": 1, "message": "no"}},
        {"jsonrpc": "2.0", "id": 6, "method": "sampling/createMessage", "params": {}},
    ):
        assert guard.observe(_line(item)) is None
        assert guard.check(_line(item))[0] == _line(item)
