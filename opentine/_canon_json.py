"""Shared canonical JSON encoders, one per distinct byte format.

Stdlib-only leaf: ``_canon`` and everything above it may import it. Each
function here is a *different* format; they are deliberately not unified,
because signatures, digests and content addresses are computed over these
bytes. ``tests/test_canonical_goldens.py`` pins every one of them.

* :func:`compact_sorted_ascii` -- sorted keys, no whitespace, ``\\uXXXX``
  escapes for non-ASCII, NaN/Infinity emitted as bare tokens, no newline.
* :func:`compact_sorted_ascii_line` -- the same plus a trailing ``b"\\n"``,
  which is part of the signed file bytes where it is used.
* :func:`utf8_strict` -- raw UTF-8 (``ensure_ascii=False``), NaN refused.
* :func:`utf8_lenient` -- raw UTF-8, NaN emitted.
* :func:`ascii_strict` -- ASCII-escaped, NaN refused.
"""

from __future__ import annotations

import json
from typing import Any

_SEPARATORS = (",", ":")


def compact_sorted_ascii(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=_SEPARATORS).encode("ascii")


def compact_sorted_ascii_str(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=_SEPARATORS)


def compact_sorted_ascii_line(value: Any) -> bytes:
    return compact_sorted_ascii(value) + b"\n"


def utf8_strict(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=_SEPARATORS, ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def utf8_lenient(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=_SEPARATORS, ensure_ascii=False).encode(
        "utf-8"
    )


def ascii_strict(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=_SEPARATORS, allow_nan=False).encode(
        "ascii"
    )


__all__ = [
    "ascii_strict",
    "compact_sorted_ascii",
    "compact_sorted_ascii_line",
    "compact_sorted_ascii_str",
    "utf8_lenient",
    "utf8_strict",
]
