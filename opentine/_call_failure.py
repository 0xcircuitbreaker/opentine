"""What a model call that failed may have cost.

A provider can generate, and charge, before the failure reaches us: a timeout, a
dropped connection or a server error says nothing about the bill, so the cost is
``unknown``, never $0. Two kinds of failure are known to cost nothing: a request
that never left (no key, no connection), and one the provider refused before it
generated anything (an HTTP 4xx). Those are recorded as not billed.
"""

from __future__ import annotations

from typing import Any

#: HTTP 4xx answers that can follow work already done: a timeout, a closed client.
_MAYBE_BILLED = frozenset({408, 499})
_UNSENT = frozenset(
    {"ConnectError", "ConnectTimeout", "PoolTimeout", "ProxyError", "UnsupportedProtocol"}
)
_MAX_CAUSES = 16


def never_sent(exc: ValueError) -> ValueError:
    """Mark *exc* as raised before anything was sent."""
    exc.opentine_unsent = True  # type: ignore[attr-defined]
    return exc


def _unsent(exc: BaseException | None) -> bool:
    for _ in range(_MAX_CAUSES):
        if exc is None:
            return False
        if isinstance(exc, ImportError) or getattr(exc, "opentine_unsent", False):
            return True
        kind = type(exc)
        if kind.__name__ in _UNSENT and kind.__module__.split(".")[0] in ("httpx", "httpcore"):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def http_status(exc: BaseException) -> int | None:
    for source in (exc, getattr(exc, "response", None)):
        for name in ("status_code", "code"):  # google-genai's errors say "code"
            status = getattr(source, name, None)
            if type(status) is int:
                return status
    return None


def not_billed(exc: BaseException) -> str:
    """Why *exc* cost nothing, or ``""`` when nobody can say that it did."""
    if _unsent(exc):
        return "the request was never sent"
    status = http_status(exc)
    if status is None or not 400 <= status < 500 or status in _MAYBE_BILLED:
        return ""
    if "content_filter" in str(exc) or "content_filter" in str(getattr(exc, "body", "")):
        return ""  # Azure can charge for a prompt its filter refused
    return f"the provider refused the request (HTTP {status})"


def failed_call(model: Any, exc: BaseException) -> dict[str, Any]:
    """``provider``, ``billing`` and ``cost`` of a failed call to adapter *model*.

    Empty for an adapter that does no metering: its successful calls record no
    price either.
    """
    meter = getattr(model, "_meter", None)
    metered: Any = None
    empty: tuple[Any, ...] = (None, {})
    for nothing in empty:
        try:
            metered = meter(nothing) if callable(meter) else None
        except Exception:  # noqa: BLE001 - metering must never hide the real failure
            continue
        break
    billing = metered.get("billing") if isinstance(metered, dict) else None
    if not isinstance(billing, dict):
        return {}
    calculation = dict(billing.get("calculation") or {})
    calculation["call_failed"] = type(exc).__name__
    if reason := not_billed(exc):
        known: dict[str, Any] = {"status": "complete", "amount_usd": "0", "known_subtotal_usd": "0"}
        calculation["not_billed"] = reason
        warnings = [f"not billed: {reason}"]
    else:
        known = {"status": "unknown", "amount_usd": None, "known_subtotal_usd": "0"}
        warnings = ["the call failed after it was sent; its cost is unknown"]
    if billing.get("status") == "unmetered":
        known, warnings = {}, list(billing.get("warnings") or [])
    billing = {**billing, **known, "warnings": warnings, "calculation": calculation}
    return {"provider": metered.get("provider") or "", "billing": billing, "cost": 0.0}


__all__ = ["failed_call", "http_status", "never_sent", "not_billed"]
