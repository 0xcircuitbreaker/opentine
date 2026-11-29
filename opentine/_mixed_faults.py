"""Seeded fault injection at tool boundaries for mixed replay (0.97).

A fault spec is ``KIND@tool:NAME`` or ``KIND@tool:*``, optionally ``~P`` with a
decimal probability in (0, 1] (default 1)::

    timeout@tool:search~0.5     rate-limit@tool:*     partial@tool:fetch

Kinds: ``timeout`` and ``rate-limit`` raise :class:`InjectedFault` into the live
code instead of answering (a served recording is not consumed); ``partial``
halves every top-level string of the response; ``schema-drift`` renames every
top-level key ``K`` of the response to ``K_v2``.

Whether tool call ``i`` (0-based, counting every tool call of the run) to tool
``NAME`` is faulted is a pure function of the seed, the specs and ``(i, NAME)``:
HMAC-SHA256 keyed by the seed over the canonical ``{spec, i, tool}``, read as a
64-bit fraction and compared with ``P``; the first spec that fires wins. The
seed and specs are fixed before the run starts and recorded in the run, so the
faults a run says it saw are recomputable from them (:func:`recompute`).
"""

from __future__ import annotations

import hashlib
import hmac
import re
from decimal import Decimal, InvalidOperation
from typing import Any

from opentine._canon import _canonical_bytes

KINDS = ("timeout", "rate-limit", "partial", "schema-drift")
RAISING = frozenset({"timeout", "rate-limit"})
_SPEC = re.compile(r"(?P<kind>[a-z-]+)@tool:(?P<tool>\*|[A-Za-z0-9_.-]{1,128})(?:~(?P<p>[0-9.]+))?")
SEED_MAX = (1 << 63) - 1
_SEED_DOMAIN = b"opentine.replay.seed\x00"


class FaultSpecError(ValueError):
    """A malformed fault spec or seed."""


class InjectedFault(RuntimeError):
    """A fault raised into live code at a tool boundary."""

    def __init__(self, kind: str, tool: str) -> None:
        super().__init__(f"injected {kind} at tool:{tool}")
        self.kind = kind
        self.tool = tool


def parse_spec(text: str) -> dict[str, str]:
    match = _SPEC.fullmatch(text.strip())
    if not match or match["kind"] not in KINDS:
        raise FaultSpecError(
            f"--inject takes KIND@tool:NAME[~P] with KIND one of {', '.join(KINDS)}, not {text!r}"
        )
    raw = match["p"] or "1"
    try:
        p = Decimal(raw)
    except InvalidOperation as exc:
        raise FaultSpecError(f"--inject probability must be a decimal, not {raw!r}") from exc
    if not (p.is_finite() and Decimal(0) < p <= Decimal(1)):
        raise FaultSpecError("--inject probability must be in (0, 1]")
    return {"kind": match["kind"], "tool": match["tool"], "p": str(p)}


def check_seed(seed: Any) -> int:
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= SEED_MAX:
        raise FaultSpecError(f"the fault seed is an integer in [0, {SEED_MAX}]")
    return seed


def commitment(seed: int, specs: list[dict[str, str]]) -> str:
    """``sha256:`` binding the seed to the specs, recorded before the run."""
    body = _canonical_bytes({"seed": check_seed(seed), "specs": specs})
    return "sha256:" + hashlib.sha256(_SEED_DOMAIN + body).hexdigest()


def _fires(seed: int, spec: dict[str, str], index: int, tool: str) -> bool:
    if spec["tool"] not in ("*", tool):
        return False
    message = _canonical_bytes({"i": index, "spec": spec, "tool": tool})
    digest = hmac.new(str(seed).encode(), message, hashlib.sha256).digest()
    fraction = int.from_bytes(digest[:8], "big")
    return Decimal(fraction) < Decimal(spec["p"]) * (1 << 64)


def decide(seed: int, specs: list[dict[str, str]], index: int, tool: str) -> str | None:
    """The fault kind tool call *index* to *tool* gets, or ``None``."""
    for spec in specs:
        if _fires(seed, spec, index, tool):
            return spec["kind"]
    return None


def recompute(seed: int, specs: list[dict[str, str]], tools: list[str]) -> list[dict[str, Any]]:
    """Every fault the seed and specs give a run whose tool calls were *tools*, in order."""
    out = []
    for index, tool in enumerate(tools):
        kind = decide(seed, specs, index, tool)
        if kind is not None:
            out.append({"call": index, "tool": tool, "kind": kind})
    return out


def alter(kind: str, outputs: dict[str, Any]) -> dict[str, Any]:
    """The response a ``partial`` or ``schema-drift`` fault hands the live code."""
    if kind == "partial":
        return {k: (v[: len(v) // 2] if isinstance(v, str) else v) for k, v in outputs.items()}
    if kind == "schema-drift":
        return {f"{k}_v2": v for k, v in outputs.items()}
    raise FaultSpecError(f"{kind} does not alter a response")


def error_of(kind: str) -> dict[str, Any]:
    """The step error a raising fault records."""
    return {"type": kind.replace("-", "_"), "injected": True, "message": f"injected {kind}"}


__all__ = ["KINDS", "RAISING", "FaultSpecError", "InjectedFault", "alter", "check_seed",
           "commitment", "decide", "error_of", "parse_spec", "recompute"]  # fmt: skip
