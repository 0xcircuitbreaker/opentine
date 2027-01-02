"""Steps the runtime records for billed work that is not the loop's own answer."""

from __future__ import annotations

from typing import Any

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
