"""What a proxied call can cost, and did, for ``tine record --budget``.

A reservation takes the dearest way the provider may bill the request: the
service tier it asks for, the tier a project or workspace setting can choose
for it, and its input written to the prompt cache. A tier the request names and
the catalog does not price gives no amount, and the call is refused. A call is
settled at the tier the reply names, with every token type at its own rate, and
with the compaction and advisor passes Claude bills beside the answer.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from opentine._model_path import canonical

#: ``(provider, model, usage, tier)`` -> USD, or ``None`` when it has no price.
Price = Callable[[str, str, dict[str, Any], str | None], float | None]
#: ``(must be priced, may also apply)``.
Tiers = tuple[tuple[str | None, ...], tuple[str | None, ...]]
STANDARD: Tiers = ((None,), ())


def _bodies(request: Any) -> list[dict[str, Any]]:
    """The request, and each request inside an inline batch."""
    if not isinstance(request, dict):
        return []
    batch = request.get("requests")
    items = (
        [i.get("params") for i in batch if isinstance(i, dict)] if isinstance(batch, list) else []
    )
    return [request, *(i for i in items if isinstance(i, dict))]


def _claude(body: dict[str, Any]) -> tuple[str | None, tuple[str | None, ...]]:
    speed = "fast" if body.get("speed") == "fast" else None
    us = f"{speed}_us" if speed else "us"
    geo = body.get("inference_geo")
    if geo == "us":
        return us, ()
    return speed, () if geo else (us,)  # a workspace can default to US-only inference


def plausible_tiers(dialect: str, provider: str, request: Any) -> Tiers:
    """The service tiers *request* may be billed at."""
    must: list[str | None] = []
    may: list[str | None] = []
    for body in _bodies(request):
        if dialect == "anthropic":
            asked, more = _claude(body)
            must.append(asked)
            may.extend(more)
            continue
        named = body.get("service_tier", body.get("serviceTier"))
        asked = None if named in (None, "", "auto", "default") else str(named)[:64]
        must.append(asked)
        # A project can default to Fast mode; a busy tier can fall back to another.
        if provider == "openai" and named != "default":
            may.extend((None, "fast", "priority"))
    return (tuple(dict.fromkeys(must)) or (None,), tuple(dict.fromkeys(may)))


def reservations(dialect: str, raw: bytes, usage: Mapping[str, int]) -> list[dict[str, int]]:
    """*usage* as plain input, then as each cache write the request can cause."""
    writes = []
    if dialect == "openai":
        writes = ["cache_write_5m", *(["cache_write_1h"] if b"12h" in raw else [])]
    elif dialect == "anthropic" and b"cache_control" in raw:
        writes = ["cache_write_5m", *(["cache_write_1h"] if b"1h" in raw else [])]
    given, output = usage["input"], usage["output"]
    return [dict(usage), *({name: given, "output": output} for name in writes)]


def dearest(price: Price, provider: str, names: Iterable[str], usages: list[dict[str, Any]],
            tiers: Tiers) -> float | None:  # fmt: skip
    """The highest price; ``None`` when a model has none for its first usage at a must tier."""
    must, may = tiers
    found: list[float] = []
    for name in names:
        for tier in (*must, *may):
            for index, usage in enumerate(usages):
                amount = price(provider, name, usage, tier)
                if amount is not None:
                    found.append(amount)
                elif tier in must and index == 0:
                    return None
    return max(found, default=None)


def reported_usage(usage: Any) -> dict[str, int] | None:
    """A reply's usage as input and output totals; ``None`` unless whole numbers >= 0."""
    if not isinstance(usage, dict) or not usage:
        return None
    if any(type(v) is not int or not 0 <= v < 10**15 for v in usage.values()):
        return None
    sides = {"input": ("input", "cache_"), "output": ("output", "reasoning")}
    return {
        side: sum(count for name, count in usage.items() if name.startswith(starts))
        for side, starts in sides.items()
    }


def settlement(price: Price, ticket: dict[str, Any], steps: list[dict[str, Any]],
               tier: str | None) -> tuple[dict[str, int], float | None] | None:  # fmt: skip
    """Tokens and USD of every pass in *steps* (the answer last); ``None`` without usage.

    A pass with no price never settles the call below its reservation."""
    *sides, answer = steps
    counted = [reported_usage(step["usage"]) for step in steps]
    if counted[-1] is None:
        return None
    usage = {name: sum(c[name] for c in counted if c) for name in ("input", "output")}
    if not ticket["priced"]:
        return usage, ticket["money"]
    provider = ticket["provider"]
    # The dearest of the asked and the answering model; no tier named is the one asked for.
    asked = [*ticket["names"], ticket["model"], canonical(answer.get("model_info"))]
    tiers = ((tier,) if tier else ticket.get("tiers", STANDARD)[0], ())
    amounts = [dearest(price, provider, {n for n in asked if n}, [answer["usage"]], tiers)]
    for side in sides:
        ran = ((side["inputs"].get("service_tier"),), ())
        name = canonical(side["model_info"])
        amounts.append(dearest(price, provider, [name], [side["usage"]], ran))
    known = sum(amount for amount in amounts if amount is not None)
    return usage, max(known, ticket["money"]) if None in amounts else known


__all__ = ["Price", "STANDARD", "Tiers", "dearest", "plausible_tiers", "reported_usage",
           "reservations", "settlement"]  # fmt: skip
