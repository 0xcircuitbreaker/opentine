"""What one read of a pack costs, in counts that do not depend on the machine.

*Work* is the function calls a read makes, plus one for every 64 bytes of JSON it scans or
writes in canonical form (the calls made for each value follow the unpacked size);
*memory* is the most Python held at once. Both may grow with the size of the pack, memory
also with the output the caller allows, and neither with anything the pack declares.
"""

from __future__ import annotations

import contextlib
import sys
import tracemalloc
from unittest import mock

from opentine import kernel
from opentine._hec import _core, _decode, _strict_json
from opentine.repository.pack import inspect_pack

#: The fixed part of the two HEC meters while counting: the real one (4 million) would hide
#: what a pack of a few hundred bytes costs.
METER_BASE = 4096
#: The output the caller allows.
BUDGET = 1 << 20
#: Holding one hole while an object is joined: a list slot and a buffer record.
HOLE_BYTES = 96
#: A JSON body as Python values, for each byte of it: `[],` takes the most, 41. One body
#: has at most 200 000 tokens (``kernel.validate_json_shape``).
VALUE_BYTES = 48
#: What makes calls for each value of a JSON body: its work is counted by size instead.
_PER_VALUE = {kernel._encode.__code__, kernel._parse_int.__code__, _strict_json.tokens.__code__}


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
    count = inside = 0
    real = _strict_json.tokens

    def event(frame, kind, arg) -> None:
        nonlocal count, inside
        if frame.f_code in _PER_VALUE and kind in ("call", "return"):
            inside += 1 if kind == "call" else -1
        elif not inside:
            count += kind in ("call", "c_call")
        if kind == "return" and frame.f_code is kernel.canonical_json.__code__ and arg:
            count += len(arg) >> 6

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
    """The peak, less what the values of the largest JSON body take."""
    largest, real = 0, kernel.canonical_json

    def canonical(value: object) -> bytes:
        nonlocal largest
        written = real(value)
        largest = max(largest, len(written))
        return written

    with _small_meters(), mock.patch.object(kernel, "canonical_json", canonical):
        tracemalloc.start()
        try:
            _read(pack)
            return tracemalloc.get_traced_memory()[1] - VALUE_BYTES * largest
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
