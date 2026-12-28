"""One OTLP request writes a bounded number of runs; the idle sweep writes the rest."""

from __future__ import annotations

from opentine import _otlp_collect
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


def test_more_open_traces_than_the_limit_are_rejected(monkeypatch):
    monkeypatch.setattr(_otlp_collect, "MAX_GROUPS", 40)
    collector, written = _collector(monkeypatch)
    assert collector.add_spans(_spans(50)) == 10
    assert len(written) == _otlp_collect.MAX_RUNS_PER_REQUEST
    logs = {"resourceLogs": [{"scopeLogs": [{"logRecords": [
        {"traceId": f"{n:032x}"} for n in range(100, 140)]}]}]}  # fmt: skip
    assert collector.add_logs(logs) == 40 - _otlp_collect.MAX_RUNS_PER_REQUEST


def test_held_spans_never_pass_the_total(monkeypatch):
    monkeypatch.setattr(_otlp_collect, "MAX_PENDING", 5)
    monkeypatch.setattr(_otlp_collect, "MAX_RUNS_PER_REQUEST", 0)
    collector, _ = _collector(monkeypatch)
    assert collector.add_spans(_spans(8)) == 3 and collector.pending() == 5
    assert collector.add_spans(_spans(2, first=20)) == 2
