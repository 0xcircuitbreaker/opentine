"""Steps the runtime records for billed work that is not the loop's own answer."""

from __future__ import annotations

from typing import Any

from opentine._call_failure import failed_call
from opentine._runtime_accounting import AccountingMixin
from opentine.graph import Run, StepKind


def record_side_calls(run: Run, response: dict[str, Any]) -> None:
    """One model step per pass a provider billed beside its answer (Claude's
    compaction and advisor passes), so each keeps its own model, tokens and price."""
    found = response.get("side_calls")
    for call in found if isinstance(found, list) else ():
        if not isinstance(call, dict):
            continue
        billing = call.get("billing") or {}
        step = run.add_step(
            StepKind.model,
            {"call": str(call.get("kind") or "")},
            cost=call.get("cost", 0),
            model_info=call.get("model") or "",
            usage=call.get("usage"),
            billing=billing,
            provider=call.get("provider") or "",
        )
        AccountingMixin._pin_billing(run, step.id, billing)
        AccountingMixin._warnings(run, call)


def record_failure(run: Run, model: Any, exc: Exception, seconds: float) -> None:
    """The error step of a model call that raised, with what it cost as far as is known.

    An exception can carry the usage a provider reported before it
    (``opentine_response``); otherwise the cost is unknown, or nothing when the
    request was never sent or was refused (:mod:`opentine._call_failure`).
    """
    partial = getattr(exc, "opentine_response", None)
    found = partial if isinstance(partial, dict) else failed_call(model, exc)
    step = run.add_step(
        StepKind.error,
        {"text": "Model invocation failed"},
        outputs={"partial": found.get("text", "")},
        duration=seconds,
        cost=found.get("cost", 0),
        model_info=model.name,
        usage=found.get("usage"),
        billing=found.get("billing"),
        provider=found.get("provider") or "",
        error={"message": str(exc), "type": type(exc).__name__},
    )
    AccountingMixin._pin_billing(run, step.id, found.get("billing") or {})


def record_judgement(
    run: Run,
    model: Any,
    spec: str,
    messages: list[dict[str, Any]],
    reply: str,
    response: Any,
) -> None:
    """One judge call as a model step that names who served it, so it can be repriced.

    *response* is the adapter's answer, or what :func:`failed_call` says of a
    failed one. *spec* (``provider:model``) is no price-list name: it stands in
    only for an adapter that reports no provider.
    """
    meta = response if isinstance(response, dict) else {}
    usage, billing, cost = (meta.get(name) for name in ("usage", "billing", "cost"))
    billing = billing if isinstance(billing, dict) else None
    provider = meta["provider"] if isinstance(meta.get("provider"), str) else ""
    served = meta.get("model") or getattr(model, "name", None)
    record_side_calls(run, meta)
    step = run.add_step(
        StepKind.model,
        {"messages": messages},
        {"text": reply},
        cost=float(cost) if isinstance(cost, (int, float)) else 0.0,
        model_info=served if provider and isinstance(served, str) else spec,
        usage=usage if isinstance(usage, dict) else None,
        billing=billing,
        provider=provider,
    )
    AccountingMixin._pin_billing(run, step.id, billing or {})
