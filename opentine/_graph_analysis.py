"""Aggregation, budgets, forks, and semantic comparison for compatibility runs."""

from __future__ import annotations

import copy
from decimal import Decimal
from typing import TYPE_CHECKING, Self

from opentine._fork_identity import fork_id, fork_record
from opentine._graph_fork_slice import _causal_transcript, fork_base, retained_closure
from opentine._graph_pricing import _slice_pricing
from opentine._graph_run import _step_cost_decimal
from opentine._graph_types import Graph, RunStatus
from opentine.billing._context import billing_context
from opentine.budget import Budget, CostBreakdown

if TYPE_CHECKING:
    from opentine._graph_diff import RunDiff
    from opentine.graph import Run


class RunAnalysisMixin:
    def cost_breakdown(self) -> CostBreakdown:
        by_model_decimal: dict[str, Decimal] = {}
        by_kind_decimal: dict[str, Decimal] = {}
        input_tokens = output_tokens = 0
        with billing_context():
            for step in self.steps:
                cost = _step_cost_decimal(step)
                by_model_decimal[step.model_info] = (
                    by_model_decimal.get(step.model_info, Decimal("0")) + cost
                )
                by_kind_decimal[step.kind.value] = (
                    by_kind_decimal.get(step.kind.value, Decimal("0")) + cost
                )
                if step.v3_kind == "subagent":
                    continue  # its usage rolls up the model calls beneath it
                input_tokens += sum(
                    int(step.usage.get(name, 0))
                    for name in ("input", "cache_read", "cache_write_5m", "cache_write_1h")
                )
                output_tokens += int(step.usage.get("output", 0)) + int(
                    step.usage.get("reasoning", 0)
                )
        by_ref: dict[str, float] = {}
        for ref, tip in self.refs.items():
            if not tip:
                continue
            try:
                ancestors = self.ancestors(tip)
            except (KeyError, ValueError):
                continue
            with billing_context():
                by_ref[ref] = float(
                    sum((_step_cost_decimal(step) for step in ancestors), Decimal("0"))
                )
        return CostBreakdown(
            total_cost=self.total_cost,
            total_tokens=input_tokens + output_tokens,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            by_model={key: float(value) for key, value in by_model_decimal.items()},
            by_kind={key: float(value) for key, value in by_kind_decimal.items()},
            by_ref=by_ref,
        )

    def set_budget(
        self,
        *,
        max_cost: float | None = None,
        max_steps: int | None = None,
        max_duration: float | None = None,
        max_usage: int | None = None,
        on_breach: str = "stop",
        strict_cost: bool = False,
    ) -> Budget:
        budget = Budget(
            max_cost=max_cost,
            max_steps=max_steps,
            max_duration=max_duration,
            max_usage=max_usage,
            on_breach=on_breach,
            strict_cost=strict_cost,
        )
        self.manifest["budget"] = budget.to_dict()
        return budget

    def budget(self) -> Budget | None:
        raw = self.manifest.get("budget")
        return Budget.from_dict(raw) if isinstance(raw, dict) and raw else None

    def fork(
        self,
        from_step_id: str,
        new_run_id: str | None = None,
        branch: str = "main",
        *,
        intent: dict | None = None,
        nonce: str | None = None,
    ) -> Self:
        fork_point = self.graph.resolve(from_step_id)
        causal = getattr(self, "_v3_causal_ids", {})
        retained = retained_closure(self, fork_point)
        graph = Graph()
        for step in self.steps:
            if step.id in retained:
                graph.add(copy.deepcopy(step))
        # The id is a pure function of things that exist at fork time (source id,
        # fork point, retained slice, branch, declared intent) plus a recorded local
        # nonce. Every attacker-influenceable input is hashed, so run_id is always a
        # 64-hex digest and cannot steer runs_dir / f"{id}.tine" out of runs_dir.
        record = fork_record(
            source_id=self.id,
            fork_point=fork_point,
            retained_ids=retained,
            branch=branch,
            intent=intent,
            nonce=nonce,
            source_metadata=self.metadata,
        )
        run_id = new_run_id or fork_id(record)
        metadata = copy.deepcopy(
            {
                key: value
                for key, value in self.metadata.items()
                # "fork" and "integrity" describe the SOURCE; inherited, the child would
                # claim an identity and a digest of bytes it was never part of.
                if key not in {"budget_state", "fork", "integrity", "tags", "warnings"}
            }
        )
        metadata.update({"forked_from": self.id, "fork_point": fork_point})
        # An explicitly named fork is not a derived act, so it records no basis.
        if new_run_id is None:
            metadata["fork"] = record
        manifest = copy.deepcopy(self.manifest)
        manifest.pop("resume_history", None)
        _slice_pricing(manifest, retained)
        model = next(
            (
                step.model_info
                for step in reversed(self.steps)
                if step.id in retained and step.model_info
            ),
            "",
        )
        if isinstance(manifest.get("model"), dict):
            manifest["model"] = {**manifest["model"]}
            if model:
                manifest["model"]["name"] = model
            else:
                manifest["model"].pop("name", None)
        forked = self.__class__(
            id=run_id,
            status=RunStatus.running,
            graph=graph,
            refs={branch: fork_point, "fork_point": fork_point},
            transcript=_causal_transcript(self.transcript, set(graph.steps), fork_point),
            manifest=manifest,
            policies=copy.deepcopy(self.policies),
            metadata=metadata,
            model_info=model,
            system_prompt=self.system_prompt,
            user_prompt=self.user_prompt,
            tags=[],
        )
        forked._v3_causal_ids = {
            step: list(values) for step, values in causal.items() if step in retained
        }
        origin = getattr(self, "_v3_payload", None)
        origin_id = getattr(self, "_v3_run_id", None)
        if isinstance(origin, dict) and isinstance(origin_id, str):
            forked._v3_fork_base = fork_base(origin)
            forked._v3_source_payload = origin
            forked._v3_source_run_id = origin_id
            forked._v3_repo = getattr(self, "_v3_repo", None)  # write_v4 reuses its envelopes
        elif isinstance(getattr(self, "_v4_origin", None), dict):
            forked._v4_source = self._v4_origin  # a v4 file: write_v4 reuses its envelopes
        return forked

    def diff(self, other: Run) -> RunDiff:
        from opentine._graph_diff import diff_runs

        return diff_runs(self, other)
