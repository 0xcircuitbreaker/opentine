"""Two runs made within one clock tick still get different ids (a coarse Windows clock)."""

import time

from opentine.graph import Run


def test_two_runs_in_one_clock_tick_get_different_ids(monkeypatch):
    monkeypatch.setattr(time, "time_ns", lambda: 1_800_000_000_000_000_000)
    assert Run().id != Run().id
