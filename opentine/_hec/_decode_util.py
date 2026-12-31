"""Decoder helpers: the derive work meter, unit holes, the want-set check."""

from __future__ import annotations

from opentine._hec._core import (
    C_UNIT_NEW,
    C_UNIT_PREFIX,
    C_UNIT_REF,
    TOKEN_BASE,
    HecError,
    Limits,
    Obj,
    Reader,
)
from opentine._hec._strict_json import PARSE_MAX, TOKEN_COST


class Ctx:
    """What a derived field may use: the object being rebuilt, earlier objects, work meters.

    ``work`` counts bytes read or hashed, ``tokens`` the JSON tokens parsed; ``forms`` is
    the size of the kept v2 forms and ``fresh`` what was kept since ``mark``.
    """

    __slots__ = (
        "body", "budget", "by_id", "forms", "fresh", "limits", "mem", "spent",
        "token_cap", "tokens", "type", "work",
    )  # fmt: skip

    def __init__(
        self, limits: Limits, budget: int | None = None, token_cap: int = TOKEN_BASE
    ) -> None:
        self.by_id: dict[bytes, Obj] = {}
        self.limits = limits
        self.work = self.mem = self.tokens = self.forms = 0
        self.spent = 0  # tokens parsed, those of undone derivations included
        self.token_cap = token_cap
        self.fresh: list[tuple[Obj, str]] = []
        self.body: bytes | None = None
        self.type = None
        cap = limits.max_hashed_bytes
        self.budget = cap if budget is None else min(budget, cap)

    def lookup(self, id_: bytes) -> Obj | None:
        return self.by_id.get(id_)

    def charge(self, nbytes: int) -> None:
        self.work += nbytes
        if self.work > self.budget:
            raise HecError("limit", "hashed bytes")

    def hold(self, ntokens: int) -> None:
        """Meter the parsed trees one derivation reads (``PARSE_MAX``), before any is built."""
        self.mem += ntokens * TOKEN_COST
        if self.mem > PARSE_MAX:
            raise HecError("limit", "parsed JSON of one derivation exceeds PARSE_MAX")

    def parse(self, ntokens: int) -> None:
        """Charge the tokens of one body before it is parsed."""
        self.tokens += ntokens
        self.spent += ntokens
        if self.tokens > self.token_cap:
            raise HecError("limit", "parsed JSON tokens")

    def remember(self, o: Obj, key: str, value) -> None:
        """Keep something about an earlier object for the rest of the decode."""
        if o.memo is None:
            o.memo = {}
        o.memo[key] = value
        self.fresh.append((o, key))

    def mark(self) -> tuple[int, int, int]:
        self.fresh = []
        return self.work, self.tokens, self.forms

    def undo(self, mark: tuple[int, int, int]) -> None:
        """Forget a derivation the decoder never runs, so both meters stay equal."""
        self.work, self.tokens, self.forms = mark
        for o, key in self.fresh:
            if o.memo is not None:
                del o.memo[key]
        self.fresh = []


def unit_hole(code: int, r_arg: Reader, r_unit: Reader, units: list, room: int) -> bytes:
    if code == C_UNIT_NEW:
        piece = r_unit.take(r_arg.uv())
        units.append(piece)
        return piece
    d = r_arg.uv()
    k = 0 if code == C_UNIT_REF else r_arg.uv()  # both read before either is checked
    if not 1 <= d <= len(units):
        raise HecError("bad-ref", "unit distance")
    if code == C_UNIT_REF:
        return units[-d]
    src = units[-d]
    if code == C_UNIT_PREFIX:
        if k > len(src):
            raise HecError("bad-ref", "prefix longer than unit")
        piece = src[:k]
    else:  # C_UNIT_EXT
        if len(src) + k > room:
            raise HecError("size-mismatch", "more output than declared")
        piece = src + r_unit.take(k)
    units.append(piece)
    return piece


def check_want(want, want_set, by_id: dict, edges, n_obj: int) -> None:
    if want_set is not None:
        if len(by_id) != len(want_set) or any(k not in want_set for k in by_id):
            raise HecError("want-mismatch", "decoded set differs from the want-set")
        return
    seen = bytearray(n_obj)
    stack = []
    for root in want.roots:
        o = by_id.get(root)
        if o is None:
            raise HecError("want-mismatch", "wanted root missing")
        stack.append(o.index)
    while stack:  # explicit stack, no recursion
        j = stack.pop()
        if not seen[j]:
            seen[j] = 1
            stack.extend(edges[j])
    if not all(seen):
        raise HecError("want-mismatch", "object not reachable from the wanted roots")
