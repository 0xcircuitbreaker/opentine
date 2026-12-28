"""What one read of a pack costs, in counts that do not depend on the machine.

*Work* is the function calls a read makes, plus one for every 64 bytes of JSON it scans;
*memory* is the most Python held at once. Both may grow with the size of the pack, memory
also with the output the caller allows, and neither with anything the pack declares.
"""

from __future__ import annotations

import contextlib
import sys
import tracemalloc
from unittest import mock

from opentine._hec import _core, _decode, _strict_json
from opentine.repository.pack import inspect_pack

#: The fixed part of the two HEC meters while counting: the real one (4 million) would hide
#: what a pack of a few hundred bytes costs.
METER_BASE = 4096
#: The output the caller allows.
BUDGET = 1 << 20
#: Holding one hole while an object is joined: a list slot and a buffer record.
HOLE_BYTES = 96


def _allowance(size: int) -> int:
    return METER_BASE + _core.WORK_PER_INPUT_BYTE * size


def work_bound(size: int) -> int:
    """Calls a pack of *size* bytes may cost: about six per hole, thirty per byte."""
    return 10_000 + 7 * _allowance(size) + 32 * size


def memory_bound(size: int) -> int:
    return (1 << 20) + 4 * BUDGET + HOLE_BYTES * _allowance(size) + 8 * size


def _read(pack: bytes) -> None:
    with contextlib.suppress(ValueError):  # a refusal costs something too
        inspect_pack(pack, max_body=BUDGET)


@contextlib.contextmanager
def _small_meters():
    with (
        mock.patch.object(_decode, "TOKEN_BASE", METER_BASE),
        mock.patch.object(_decode, "HOLE_BASE", METER_BASE),
    ):
        yield


def work(pack: bytes) -> int:
    count = 0
    real = _strict_json.tokens

    def event(frame, kind, arg) -> None:
        nonlocal count
        count += kind in ("call", "c_call")

    def tokens(body: bytes, cap: int) -> int:
        nonlocal count
        count += len(body) >> 6
        return real(body, cap)

    before = sys.getprofile()
    with _small_meters(), mock.patch.object(_strict_json, "tokens", tokens):
        sys.setprofile(event)
        try:
            _read(pack)
        finally:
            sys.setprofile(before)
    return count


def memory(pack: bytes) -> int:
    with _small_meters():
        tracemalloc.start()
        try:
            _read(pack)
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()


def over(pack: bytes) -> str | None:
    """Which bound the read of *pack* breaks, or None."""
    for name, spent, bound in (
        ("work", work(pack), work_bound(len(pack))),
        ("memory", memory(pack), memory_bound(len(pack))),
    ):
        if spent > bound:
            return f"{name} {spent} is over {bound} for a pack of {len(pack)} bytes"
    return None
