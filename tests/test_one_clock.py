"""One wall clock (``opentine._utc``): no module keeps its own copy, and one variable moves it."""

from __future__ import annotations

import re
import time
from pathlib import Path

import pytest

from opentine import _utc

PACKAGE = Path(_utc.__file__).resolve().parent
#: A second "now": a zero-argument function of that name, or milliseconds worked out by hand.
COPY = re.compile(
    r"def _?(?:now|now_ms|clock_ms|rfc3339|upgraded_at)\((?:\)|ms: int\)|seconds: float\))"
    r"|time\.time\(\) \* 1000|time_ns\(\) // 1_000_000"
)


def test_no_module_keeps_its_own_clock():
    found = [
        f"{path.relative_to(PACKAGE).as_posix()}: {match[0]}"
        for path in sorted(PACKAGE.rglob("*.py"))
        if path.name != "_utc.py"
        for match in COPY.finditer(path.read_text(encoding="utf-8"))
    ]
    assert found == []


def test_the_spellings_agree_on_one_instant(monkeypatch):
    monkeypatch.setattr(time, "time", lambda: 1_767_323_045.999)
    monkeypatch.setattr(time, "time_ns", lambda: 1_767_323_045_999_000_000)
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    assert _utc.now() == _utc.build_time() == "2026-01-02T03:04:05Z"
    assert _utc.now_ms() == 1_767_323_045_999
    assert _utc.rfc3339_ms(_utc.now_ms()) == _utc.now()
    assert _utc.parse_ms(_utc.now()) == 1_767_323_045_000


@pytest.mark.parametrize("value", ["", "soon", "-1"])
def test_only_build_time_reads_source_date_epoch(monkeypatch, value):
    monkeypatch.setattr(time, "time", lambda: 1_767_323_045.0)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    assert _utc.build_time() == "2023-11-14T22:13:20Z"
    assert _utc.now() == "2026-01-02T03:04:05Z"
    monkeypatch.setenv("SOURCE_DATE_EPOCH", value)
    assert _utc.build_time() == "2026-01-02T03:04:05Z"


def test_a_time_without_an_offset_is_refused():
    with pytest.raises(ValueError):
        _utc.parse_ms("2026-01-02T03:04:05")
