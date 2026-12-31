"""Strict JSON for the derived ``legacy_step_id``: read bodies as OpenTine reads them.

Decoder side and input-controlled: bounded, linear checks first. A body must be
the v3 canonical JSON (SPEC 0.2) of what it parses to, or derivation is refused
(``derive``). The hash is over the v2 canonical form (SPEC 0.3).
"""

from __future__ import annotations

import codecs
import hashlib
import json
import math
import re
from decimal import Decimal

from opentine._canon_json import ascii_strict
from opentine._hec._core import HecError

MAX_JSON_DEPTH = 512  # = opentine.kernel.MAX_JSON_DEPTH
EVENT_TOKENS = 200_000  # kernel.validate_json_shape default (events)
_TOK_MIN, _TOK_MAX = 200_000, 16_000_000  # _artifact_io.compact_token_budget (blobs)
INT_MAX = 9_007_199_254_740_991
#: One structural byte, or a run of whole strings (skipped without a step per byte).
_JSON_TOK = re.compile(rb'(?:"[^"\\]*+(?:\\.[^"\\]*+)*+(?:"|\\?\Z))++|[\[{\]},:]', re.S)
_ESC, _RAW = json.encoder.encode_basestring_ascii, json.encoder.encode_basestring
_SLICE = 1 << 14  # chars per escaped string piece (at most 12 bytes each)
#: Worst-case parsed-tree bytes per structural token (a list/dict/str object and its slot).
TOKEN_COST = 64
#: Parsed-tree bytes one derivation may build (~1M tokens), the same for every encoder and
#: decoder whatever its budget, so a writer never self-derives what a reader refuses.
PARSE_MAX = 64 * 1024 * 1024


def tokens(body: bytes, max_tokens: int) -> int:
    """The structural token count of *body*, or -1 past the depth or token cap.

    A NUL byte anywhere before a cap is passed makes the count 0.
    """
    nul = body.find(0)
    depth = count = 0
    for m in _JSON_TOK.finditer(body, 0, len(body) if nul < 0 else nul):
        c = body[m.start()]
        if c == 0x22:
            continue
        count += 1
        if c in b"[{":
            depth += 1
        elif c in b"]}":
            depth -= 1
        if depth > MAX_JSON_DEPTH or count > max_tokens:
            return -1
    return count if nul < 0 else 0


def _parse_int(v: str):
    i = int(v)
    return i if abs(i) <= INT_MAX else float(v)


def utf16(key: str) -> bytes:
    return key.encode("utf-16be")


def _repr(v) -> str:
    if isinstance(v, float) and not math.isfinite(v):
        raise ValueError("NaN/Infinity")
    return repr(v)


def _number(v) -> str:
    if isinstance(v, int):
        if abs(v) > INT_MAX:
            raise ValueError("wide integer")
        return str(v)
    if not math.isfinite(v):
        raise ValueError("NaN/Infinity")
    if v == 0:
        return "0"
    raw = repr(v).lower()
    if 1e-6 <= abs(v) < 1e21:
        raw = format(Decimal(raw), "f") if "e" in raw else raw
        return raw.rstrip("0").rstrip(".") if "." in raw else raw
    coef, exp = (raw if "e" in raw else format(v, ".15e")).split("e")
    return "{}e{:+d}".format(coef.rstrip("0").rstrip("."), int(exp))


def _write(v, add, text, number, order, depth: int = 0) -> None:
    """The JSON text of *v*, handed to *add* piece by piece (no whole copy of a body)."""
    if isinstance(v, str):
        add('"')
        for i in range(0, len(v), _SLICE):
            add(text(v[i : i + _SLICE])[1:-1])
        add('"')
    elif v is None or isinstance(v, bool):
        add("null" if v is None else "true" if v else "false")
    elif isinstance(v, (int, float)):
        add(number(v))
    elif depth >= MAX_JSON_DEPTH:
        raise ValueError("too deep")
    elif isinstance(v, list):
        sep = "["
        for x in v:
            add(sep)
            _write(x, add, text, number, order, depth + 1)
            sep = ","
        add("]" if v else "[]")
    elif isinstance(v, dict):
        sep = "{"
        for k in sorted(v, key=order):
            add(sep)
            _write(k, add, text, number, order)
            add(":")
            _write(v[k], add, text, number, order, depth + 1)
            sep = ","
        add("}" if v else "{}")
    else:
        raise TypeError("not JSON")


def write_v3(v, add, depth: int = 0) -> None:
    """``kernel.canonical_json`` (SPEC 0.2)."""
    _write(v, add, _RAW, _number, utf16, depth)


def write_v2(v, add, depth: int = 0) -> None:
    """:func:`canonical_v2` (SPEC 0.3)."""
    _write(v, add, _ESC, _repr, None, depth)


class Pieces:
    """Collect small text pieces and hand them on as bytes, about 64 KiB at a time."""

    __slots__ = ("at", "parts", "room", "to")

    def __init__(self, to) -> None:
        self.parts: list[str] = []
        self.to, self.room, self.at = to, 1 << 16, 0

    def add(self, text: str) -> None:
        self.parts.append(text)
        self.at += len(text)
        self.room -= len(text) + 8
        if self.room < 0:
            self.flush()

    def flush(self) -> None:
        parts, self.parts, self.room = self.parts, [], 1 << 16
        if parts:
            self.to("".join(parts).encode("utf-8"))


def _is_v3(v, body: bytes) -> bool:
    view, at = memoryview(body), 0

    def same(b: bytes) -> None:
        nonlocal at
        if view[at : at + len(b)] != b:
            raise ValueError("not canonical")
        at += len(b)

    pieces = Pieces(same)
    write_v3(v, pieces.add)
    pieces.flush()
    return at == len(body)


def _utf8(body: bytes) -> str:
    """``body.decode()`` in pieces: a whole-body decode of astral text peaks near 5x it."""
    d, view = codecs.getincrementaldecoder("utf-8")("strict"), memoryview(body)
    parts = [d.decode(view[i : i + (1 << 16)]) for i in range(0, len(body), 1 << 16)]
    parts.append(d.decode(b"", final=True))
    return "".join(parts)


def load(body: bytes, ctx, blob: bool = False) -> dict:
    """Parse a body under OpenTine's reader rules; anything else is ``derive``."""
    ctx.charge(len(body))
    budget = min(_TOK_MAX, max(_TOK_MIN, len(body))) if blob else EVENT_TOKENS
    n = tokens(body, budget)
    if n < 0:
        raise HecError("derive", "JSON nested too deeply or too many tokens")
    ctx.hold(n + 1)
    ctx.parse(n + 1)
    try:
        v = json.loads(_utf8(body), parse_int=_parse_int)
        if not _is_v3(v, body):
            raise ValueError("not canonical")
    except (ValueError, RecursionError, UnicodeError) as exc:
        raise HecError("derive", f"not canonical JSON: {exc}") from None
    if not isinstance(v, dict):
        raise HecError("derive", "body is not an object")
    return v


def canonical_v2(o) -> bytes:
    """``_canon._canonical_bytes`` over plain parsed JSON (SPEC 0.3)."""
    return ascii_strict(o)


def hash_v2(o, ctx) -> str:
    """sha256 of ``canonical_v2(o)``, charging each piece before hashing it."""
    h = hashlib.sha256()

    def feed(piece: bytes) -> None:
        ctx.charge(len(piece))
        h.update(piece)

    pieces = Pieces(feed)
    write_v2(o, pieces.add)
    pieces.flush()
    return h.hexdigest()
