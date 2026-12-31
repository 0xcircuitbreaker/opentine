"""One OTLP request writes a bounded number of runs; the idle sweep writes the rest."""

from __future__ import annotations

import threading

import httpx
import pytest

from opentine import _otlp_collect, _otlp_http
from opentine._otlp_collect import OtlpCollector


def _spans(count: int, first: int = 0) -> dict:
    spans = [{"traceId": f"{n:032x}", "spanId": f"{n + 1:016x}", "name": "chat m",
              "startTimeUnixNano": "1", "endTimeUnixNano": "2",
              "attributes": [{"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}}]}
             for n in range(first, first + count)]  # fmt: skip
    return {"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]}


def _collector(monkeypatch) -> tuple[OtlpCollector, list]:
    written: list = []
    monkeypatch.setattr(_otlp_collect, "write_run", lambda events, *_: written.append(events))
    return OtlpCollector(lambda run: run, idle=1e9), written


def test_a_request_writes_a_bounded_number_of_runs(monkeypatch):
    collector, written = _collector(monkeypatch)
    limit = _otlp_collect.MAX_RUNS_PER_REQUEST
    assert collector.add_spans(_spans(limit * 3)) == 0
    assert len(written) == limit and collector.pending() == limit * 2
    collector.flush_idle()  # finished groups are due whatever the idle timeout is
    assert len(written) == limit * 3 and collector.pending() == 0


def _open(count: int, first: int = 0) -> dict:
    """Spans whose root never comes."""
    document = _spans(count, first)
    for span in document["resourceSpans"][0]["scopeSpans"][0]["spans"]:
        span["parentSpanId"] = "f" * 16
    return document


def test_finished_traces_are_never_rejected_for_others_that_are_open(monkeypatch):
    monkeypatch.setattr(_otlp_collect, "MAX_GROUPS", 40)
    collector, written = _collector(monkeypatch)
    assert collector.add_spans(_open(40)) == 0 and written == []
    batches = [collector.add_spans(_spans(50, first=1000 * n)) for n in range(1, 6)]
    assert batches == [0] * 5
    collector.flush_all()
    assert sum(len(events) for events in written) == 40 + 250 and collector.pending() == 0


def test_a_new_trace_closes_the_quietest_open_one(monkeypatch):
    monkeypatch.setattr(_otlp_collect, "MAX_GROUPS", 3)
    collector, written = _collector(monkeypatch)
    collector.add_spans(_open(3))
    collector.add_spans(_open(1))  # trace 0 is heard again, so trace 1 is the quietest
    assert collector.add_spans(_open(1, first=9)) == 0 and len(written) == 1
    assert {key[1][-1] for key in collector._groups} == {"0", "2", "9"}


def test_a_request_that_does_not_fit_is_refused_whole(monkeypatch):
    monkeypatch.setattr(_otlp_collect, "MAX_PENDING", 5)
    monkeypatch.setattr(_otlp_collect, "MAX_RUNS_PER_REQUEST", 0)
    collector, written = _collector(monkeypatch)
    assert collector.add_spans(_spans(8)) == 3 and collector.pending() == 5
    with pytest.raises(_otlp_collect.Full):
        collector.add_spans(_spans(2, first=20))
    assert collector.pending() == 5
    collector.flush_idle()
    assert len(written) == 5
    assert collector.add_spans(_spans(2, first=20)) == 0


def test_too_many_waiting_runs_refuse_the_next_request(monkeypatch):
    monkeypatch.setattr(_otlp_collect, "MAX_WAITING", 4)
    monkeypatch.setattr(_otlp_collect, "MAX_RUNS_PER_REQUEST", 0)
    collector, _ = _collector(monkeypatch)
    assert collector.add_spans(_spans(4)) == 0
    with pytest.raises(_otlp_collect.Full):
        collector.add_spans(_spans(1, first=9))


def test_the_http_endpoint_asks_for_a_retry(monkeypatch):
    monkeypatch.setattr(_otlp_collect, "MAX_WAITING", 0)
    collector, _ = _collector(monkeypatch)
    collector.add_spans(_open(1))
    server = _otlp_http.OtlpServer(("127.0.0.1", 0), collector, 1 << 20)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/v1/traces"
        answer = httpx.post(url, json=_open(1), trust_env=False)
        assert answer.status_code == 503 and int(answer.headers["Retry-After"]) > 0
    finally:
        server.shutdown()
        server.server_close()
