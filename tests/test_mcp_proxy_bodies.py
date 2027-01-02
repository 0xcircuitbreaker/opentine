"""What the MCP relay's guard and record see is what the server and the client read."""

from __future__ import annotations

import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from opentine.mcp import proxy_answers, proxy_http, proxy_record
from opentine.mcp.proxy_record import CLIENT, SERVER, McpRecorder

CALL = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t"}}
ANSWER = {"jsonrpc": "2.0", "id": 1, "result": {"text": "hello"}}
DATA = b"data: " + json.dumps(ANSWER).encode()


class _Guard:
    advisory = False

    def __init__(self):
        self.asked: list[bytes] = []

    def check(self, raw):
        self.asked.append(raw)
        return raw, None, None


class _World:
    """A relay in front of an upstream that keeps what it got and sends *answer*."""

    def __init__(self, tmp_path):
        self.got: list[tuple[bytes, list[str]]] = []
        self.answer: tuple[bytes, dict[str, str]] = (
            json.dumps(ANSWER).encode(), {"Content-Type": "application/json"},
        )  # fmt: skip
        self.status = 200
        world = self

        class Upstream(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers["Content-Length"]))
                world.got.append((body, self.headers.get_all("Content-Type")))
                data, headers = world.answer
                self.send_response(world.status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()
        self.recorder = McpRecorder(tmp_path / "run.tine", ["x"], "http")
        self.guard = _Guard()
        url = f"http://127.0.0.1:{self.upstream.server_address[1]}/mcp"
        self.relay = proxy_http.start(("127.0.0.1", 0), url, self.recorder, self.guard)

    def post(self, body: bytes, *kinds: str) -> tuple[int, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.relay.port, timeout=60)
        connection.putrequest("POST", "/mcp")
        for kind in kinds:
            connection.putheader("Content-Type", kind)
        connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        response = connection.getresponse()
        found = response.status, response.read()
        connection.close()
        return found

    def stop(self):
        for server in (self.relay, self.upstream):
            server.shutdown()
            server.server_close()
        return self.recorder.close(0)


@pytest.fixture
def world(tmp_path):
    return _World(tmp_path)


@pytest.mark.parametrize("kinds", [
    ("application/json; charset=utf-7",),
    ('application/json;CHARSET = "UTF-7-IMAP"',),
    ("application/json; charset=utf-8; charset=utf-16",),
    ("application/json; charset*=utf-7",),
    ("application/json", "application/json; charset=utf-7"),
])  # fmt: skip
def test_a_body_labelled_with_another_charset_is_refused(world, kinds):
    body = json.dumps(CALL).replace("tools/call", "+AHQAbwBvAGwAcwAvAGMAYQBsAGw-").encode()
    status, _ = world.post(body, *kinds)
    run = world.stop()
    assert status == 415 and world.got == [] and world.guard.asked == [] and run.steps == []


@pytest.mark.parametrize(("kinds", "upstream"), [
    (("application/json",), "application/json"),
    (('application/json; charset="UTF-8"',), "application/json"),
    (("Application/JSON ; x=1;charset=utf8",), "Application/JSON"),
    ((), "application/json"),
])  # fmt: skip
def test_the_upstream_gets_one_content_type_without_parameters(world, kinds, upstream):
    body = json.dumps(CALL).encode()
    assert world.post(body, *kinds)[0] == 200
    run = world.stop()
    assert world.got == [(body, [upstream])] and world.guard.asked == [body]
    assert [step.outputs for step in run.steps] == [{"result": ANSWER["result"]}]
    assert run.metadata["mcp_proxy"]["complete"] and "unrecorded" not in run.metadata["mcp_proxy"]


@pytest.mark.parametrize("stream", [
    DATA + b"\n\n",
    b"\xef\xbb\xbf" + DATA + b"\n\n",
    b"event: message\r" + DATA + b"\r\r",
    b": note\r\n" + DATA + b"\r\n\r\n",
    DATA + b"\n",
    DATA,
], ids=["lf", "mark", "cr", "crlf", "no-blank-line", "cut-off"])  # fmt: skip
def test_an_event_stream_is_recorded_as_a_client_reads_it(world, stream):
    world.answer = stream, {"Content-Type": "text/event-stream"}
    assert world.post(json.dumps(CALL).encode(), "application/json") == (200, stream)
    run = world.stop()
    assert [step.outputs for step in run.steps] == [{"result": ANSWER["result"]}]


class _Fed:
    def __init__(self):
        self.messages: list[tuple[bytes, bool]] = []

    def feed(self, _sender, raw, oversize=False):
        self.messages.append((raw, oversize))


@pytest.mark.parametrize("end", [b"\n", b"\r", b"\r\n"])
def test_an_event_stream_is_split_the_same_however_it_arrives(end):
    stream = b"\xef\xbb\xbf" + end.join([b"data: a", b"data:b", b"", b"", b"id: 1", b"data: c", b"", b""])  # fmt: skip  # noqa: E501
    for size in (1, 2, 3, 7, len(stream)):
        fed = _Fed()
        feed = proxy_answers.SseFeed(fed)
        for at in range(0, len(stream), size):
            feed.write(stream[at : at + size])
        feed.close()
        assert fed.messages == [(b"a\nb\n", False), (b"c\n", False)]


def test_an_oversize_event_is_noted_and_the_next_one_is_read(monkeypatch):
    monkeypatch.setattr(proxy_answers, "MAX_MESSAGE", 20)
    fed = _Fed()
    feed = proxy_answers.SseFeed(fed)
    for _ in range(9):
        feed.write(b"data: 12345")
    feed.write(b"\n\ndata: ok\n\n")
    assert [oversize for _, oversize in fed.messages] == [True, False]
    assert fed.messages[1][0] == b"ok\n"


def test_an_encoded_answer_is_noted_as_unreadable(world):
    world.answer = b"\x1f\x8b", {"Content-Type": "application/json", "Content-Encoding": "gzip"}
    assert world.post(json.dumps(CALL).encode(), "application/json") == (200, b"\x1f\x8b")
    run = world.stop()
    assert {"message": {"opentine_unreadable": "Content-Encoding gzip"}} in [
        step.outputs for step in run.steps
    ]
    assert run.metadata["mcp_proxy"]["complete"] is False


def _meta(run):
    return run.metadata["mcp_proxy"]


@pytest.mark.parametrize("kind", [
    "application/jsonx", "application/json, text/plain", "APPLICATION/JSON-RPC", "text/plain",
    "application/json-rpc; charset=utf-8", "application/vnd.api+json", None,
])  # fmt: skip
def test_a_json_answer_of_any_type_is_recorded(world, kind):
    world.answer = world.answer[0], {"Content-Type": kind} if kind else {}
    assert world.post(json.dumps(CALL).encode(), "application/json")[0] == 200
    run = world.stop()
    assert [step.outputs for step in run.steps] == [{"result": ANSWER["result"]}]
    assert _meta(run)["complete"]


@pytest.mark.parametrize("kind", [
    "text/event-streamx", "text/event-stream, application/json", "Text/Event-Stream;x=1",
])  # fmt: skip
def test_an_event_stream_of_a_similar_type_is_recorded(world, kind):
    world.answer = DATA + b"\n\n", {"Content-Type": kind}
    world.post(json.dumps(CALL).encode(), "application/json")
    run = world.stop()
    assert [step.outputs for step in run.steps] == [{"result": ANSWER["result"]}]


@pytest.mark.parametrize(("body", "headers"), [
    (DATA + b"\n\n", {"Content-Type": "text/plain"}),  # an event stream under another name
    (DATA + b"\n\n", {}),
    (b"<p>hello</p>", {"Content-Type": "text/html"}),
    (json.dumps(ANSWER).encode("utf-16"), {"Content-Type": "application/json"}),
    (b'{"id": 1', {"Content-Type": "application/json"}),
    (b'"hello"', {"Content-Type": "application/json"}),
    (b"\x1f\x8b", {"Content-Type": "application/octet-stream", "Content-Encoding": "gzip"}),
    (DATA.replace(b"{", b"+AHs-") + b"\n\n", {"Content-Type": "text/event-stream;charset=utf-7"}),
    (b": \xe2\x80\xa8" + DATA + b"\n\n", {"Content-Type": "text/event-stream"}),
])  # fmt: skip
def test_an_answer_that_is_not_recorded_marks_the_run_incomplete(world, body, headers):
    world.answer = body, headers
    assert world.post(json.dumps(CALL).encode(), "application/json") == (200, body)
    run = world.stop()
    assert _meta(run)["complete"] is False and _meta(run)["unrecorded"] >= 1
    assert len(run.steps) >= 2  # the call, and what stands for the answer


@pytest.mark.parametrize(("body", "kind", "steps"), [
    (b"Accepted", "text/plain", 0),
    (b"Accepted", "text/plain;charset=ISO-8859-1", 0),
    (b"ok\n", "text/html", 0),
    (b"null", "application/json", 0),
    (b"Accepted", None, 0),
    (json.dumps({"method": "notifications/x"}).encode(), "text/plain", 1),
    (json.dumps([CALL]).encode(), "application/json", 1),
])  # fmt: skip
def test_text_in_a_202_is_not_missed_and_a_message_is_kept(world, body, kind, steps):
    world.status, world.answer = 202, (body, {"Content-Type": kind} if kind else {})
    sent = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode()
    assert world.post(sent, "application/json") == (202, body)
    run = world.stop()
    assert _meta(run)["complete"] and len(run.steps) == 1 + steps


@pytest.mark.parametrize("body", [
    DATA + b"\n\n",
    json.dumps(ANSWER).encode("utf-16"),
    b'{"id": 1, "result": ' + b"9" * 5000 + b"}",
], ids=["stream", "utf-16", "long-number"])  # fmt: skip
def test_a_message_in_a_202_that_cannot_be_read_marks_the_run_incomplete(world, body):
    world.status, world.answer = 202, (body, {"Content-Type": "text/plain"})
    world.post(json.dumps(CALL).encode(), "application/json")
    assert _meta(world.stop())["complete"] is False


@pytest.mark.parametrize(("body", "kind", "steps", "complete"), [
    (b"event: ping\ndata: ping\n\nevent: message\n" + DATA + b"\n\n", "text/event-stream", 2, True),
    (b"event: ping\n\ndata: ping\n\n" + DATA + b"\n\n", "text/event-stream", 2, False),
    (b"event: ping\ndata: x" + DATA + b"\n\n" + DATA + b"\n\n", "text/event-stream", 2, False),
    (b"\n", "application/json", 1, True),
], ids=["ping", "name-of-another", "message-in-it", "line-end"])  # fmt: skip
def test_what_clients_skip_does_not_mark_the_run_incomplete(world, body, kind, steps, complete):
    world.answer = body, {"Content-Type": kind}
    assert world.post(json.dumps(CALL).encode(), "application/json") == (200, body)
    run = world.stop()
    assert _meta(run)["complete"] is complete and len(run.steps) == steps


@pytest.mark.parametrize(("status", "headers", "complete"), [
    (307, {"Location": "https://other.example/mcp"}, False),
    (308, {"Location": "//other.example/mcp"}, False),
    (307, {"Location": "/mcp/"}, True),
    (404, {"Content-Type": "text/plain"}, True),
])  # fmt: skip
def test_a_redirect_past_the_relay_marks_the_run_incomplete(world, status, headers, complete):
    world.status, world.answer = status, (b"see there", headers)
    assert world.post(json.dumps(CALL).encode(), "application/json") == (status, b"see there")
    run = world.stop()
    assert _meta(run)["complete"] is complete


def test_an_oversize_or_dropped_message_marks_the_run_incomplete(tmp_path):
    for name in ("oversize", "dropped"):
        recorder = McpRecorder(tmp_path / f"{name}.tine", ["x"], "http")
        if name == "oversize":
            recorder.feed(SERVER, b"{", True)
        else:
            recorder.dropped = 1
        assert _meta(recorder.close(0))["complete"] is False


@pytest.mark.parametrize("answer", [
    b'{"id": 1, "result": {"text": "\\ud800"}}',
    b'{"id": 1, "result": {"text": NaN}}',
])  # fmt: skip
def test_a_message_the_run_cannot_hold_leaves_a_step(tmp_path, answer):
    said: list[str] = []
    recorder = McpRecorder(tmp_path / "run.tine", ["x"], "http", said.append)
    recorder.feed(CLIENT, json.dumps(CALL).encode())
    recorder.feed(SERVER, answer)
    recorder.feed(CLIENT, json.dumps({**CALL, "id": 2}).encode())
    recorder.feed(SERVER, json.dumps({**ANSWER, "id": 2}).encode())
    # A request it cannot hold, and never answered: the run is still saved.
    recorder.feed(CLIENT, b'{"id": "\\ud800", "method": "tools/call", "params": {}}')
    run = recorder.close(0)
    assert [step.inputs["id"] for step in run.steps] == [1, 2, "?"]
    assert [step.outputs for step in run.steps] == [
        {"unrecorded": True}, {"result": ANSWER["result"]}, {"unrecorded": True},
    ]  # fmt: skip
    meta = proxy_record.Run.load(tmp_path / "run.tine").metadata["mcp_proxy"]
    assert meta["complete"] is False and meta["unrecorded"] == 2 and len(said) == 2


def test_a_json_answer_may_begin_with_a_byte_order_mark(tmp_path):
    recorder = McpRecorder(tmp_path / "run.tine", ["x"], "http")
    recorder.feed(CLIENT, json.dumps(CALL).encode())
    recorder.feed(SERVER, b"\xef\xbb\xbf" + json.dumps(ANSWER).encode())
    assert [step.outputs for step in recorder.close(0).steps] == [{"result": ANSWER["result"]}]


def test_a_long_content_type_takes_no_time() -> None:
    started = time.perf_counter()
    for _ in range(20):
        assert proxy_answers.charset_problem(["charset" * 8_500]) is None
    assert time.perf_counter() - started < 5
