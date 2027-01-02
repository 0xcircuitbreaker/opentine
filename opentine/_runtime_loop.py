"""Model/tool execution loop; every invocation is recorded exactly once."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from opentine._runtime_billing import record_side_calls
from opentine.autosave import Autosaver
from opentine.cache import CacheEntry, semantic_key
from opentine.graph import Run, RunStatus, StepKind

_clock = time.monotonic  # budget duration source; tests inject it


class RuntimeLoopMixin:
    async def _invoke(self, run: Run, messages: list[dict[str, Any]], request: dict[str, Any]):
        started = time.monotonic()
        try:
            response = await self.model.complete(
                messages,
                tools=self.schemas if self.tools else None,
                system=self.system,
            )
        except Exception as exc:
            partial = getattr(exc, "opentine_response", None)
            partial = partial if isinstance(partial, dict) else {}
            step = run.add_step(
                StepKind.error,
                {"text": "Model invocation failed"},
                outputs={"partial": partial.get("text", "")},
                duration=time.monotonic() - started,
                cost=partial.get("cost", 0),
                model_info=self.model.name,
                usage=partial.get("usage"),
                billing=partial.get("billing"),
                provider=partial.get("provider") or "",
                error={"message": str(exc), "type": type(exc).__name__},
            )
            self._pin_billing(run, step.id, partial.get("billing") or {})
            raise
        duration = time.monotonic() - started
        cache_key = semantic_key("model.complete", request)
        run.cache[cache_key] = CacheEntry(
            cache_key,
            "model.complete",
            dict(response),
            {"mode": "rerun", "model": self.model.name},
        ).to_dict()
        return response, duration

    def _record_model(
        self, run: Run, response: dict[str, Any], duration: float
    ) -> tuple[dict[str, Any], list[dict[str, Any]], bool]:
        self._warnings(run, response)
        record_side_calls(run, response)
        text = response.get("text", "")
        tool_calls = [
            {**call, "id": call.get("id") or f"opentine-{len(run.steps)}-{index}"}
            for index, call in enumerate(response.get("tool_calls", []))
        ]
        refusal = response.get("refusal")
        kind = (
            StepKind.error
            if refusal
            else StepKind.think
            if text and tool_calls
            else StepKind.model
            if tool_calls or not text
            else StepKind.done
        )
        outputs = {
            key: response[key]
            for key in (
                "refusal",
                "thinking",
                "reasoning_content",
                "content_blocks",
                "anthropic_content",
                "google_content",
                "response_items",
            )
            if response.get(key)
        }
        if tool_calls:
            outputs["tool_calls"] = tool_calls
        billing = response.get("billing") or {}
        step = run.add_step(
            kind,
            {"text": text},
            outputs=outputs,
            cost=response.get("cost", 0),
            duration=duration,
            model_info=response.get("model") or self.model.name,
            usage=response.get("usage"),
            billing=billing,
            # The adapter names who served the call; recorded beside the usage it
            # was billed from, so cost is a function of the record alone.
            provider=response.get("provider") or "",
            error={"message": str(refusal), "type": "ModelRefusal"} if refusal else None,
        )
        self._pin_billing(run, step.id, billing)
        assistant = {"step_id": step.id, "role": "assistant", "content": text}
        if tool_calls:
            assistant["tool_calls"] = tool_calls
        for key in (
            "response_items",
            "reasoning_content",
            "content_blocks",
            "anthropic_content",
            "google_content",
            "refusal",
        ):
            # Incomplete provider-native call/reasoning items are valuable audit
            # evidence but are not a valid continuation point. Replaying them on
            # resume can recreate an unterminated tool-call batch.
            if response.get(key) and (not refusal or key == "refusal"):
                assistant[key] = response[key]
        run.transcript.append(dict(assistant))
        message = {key: value for key, value in assistant.items() if key != "step_id"}
        return message, tool_calls, bool(refusal)

    async def _execute_tools(
        self,
        run: Run,
        messages: list[dict[str, Any]],
        tool_calls: list[dict[str, Any]],
        exhausted: Callable[[], bool] | None = None,
    ) -> None:
        # The budget (and 0.91: the stop policy) is checked before each call; once
        # spent, the rest are answered, not run, keeping the batch whole for a resume.
        spent = False
        for call in tool_calls:
            name, arguments = call["name"], call.get("arguments", {})
            call_id, started = call.get("id") or name, time.monotonic()
            cache_key = semantic_key("tool.call", {"arguments": arguments, "name": name})
            halted = self._stop_halted(run)
            if spent or halted or (exhausted is not None and exhausted()):
                why = "halted by the stop policy" if halted else "run budget exhausted"
                spent, result = True, f"[Tool output from {name}] Error: not executed: {why}"
            else:
                result = await self._run_tool(run, name, arguments, cache_key)
            duration = time.monotonic() - started
            step = run.add_step(
                StepKind.tool,
                {"arguments": arguments, "name": name},
                outputs={"result": result},
                tool_info={"name": name},
                duration=duration,
            )
            message = {
                "step_id": step.id,
                "role": "tool",
                "content": result,
                "name": name,
                "tool_call_id": call_id,
            }
            run.transcript.append(message)
            messages.append({key: value for key, value in message.items() if key != "step_id"})

    async def _run_tool(self, run: Run, name: str, arguments: Any, cache_key: str) -> Any:
        try:
            result = await self._call_tool(name, arguments)
        except Exception as exc:
            result = f"[Tool output from {name}] Error: {exc}"
            run.add_step(
                StepKind.error,
                {"error": result, "tool": name},
                outputs={"result": result},
                error={"message": str(exc), "type": type(exc).__name__},
            )
            return result
        run.cache[cache_key] = CacheEntry(
            cache_key,
            "tool.call",
            {"result": result},
            {"mode": "rerun", "tool": name},
        ).to_dict()
        return result

    async def _continue(
        self,
        run: Run,
        messages: list[dict[str, Any]],
        autosaver: Autosaver | None = None,
    ) -> Run:
        budget = run.budget()
        prior_duration, continued_at = run.total_duration, _clock()

        def elapsed_duration() -> float:
            return prior_duration + _clock() - continued_at

        def exhausted() -> bool:
            assert budget is not None
            breach = budget.check(
                cost=run.total_cost,
                usage=run.total_tokens,
                steps=len(run.steps),
                duration=max(run.total_duration, elapsed_duration()),
            )
            return breach is not None

        for _ in range(self.max_steps):
            if self._stop_halted(run):
                return run
            if budget is not None and self._enforce_budget(
                run, budget, elapsed_duration=elapsed_duration()
            ):
                return run
            request = {
                "messages": messages,
                "model": self.model.name,
                "system": self.system,
                "temperature": 0.0,
                "tools": self.schemas if self.tools else None,
            }
            response, duration = await self._invoke(run, messages, request)
            assistant, tool_calls, refused = self._record_model(run, response, duration)
            messages.append(assistant)
            if budget is not None and not refused and tool_calls and exhausted():
                # Breached before the first call: answer every call, unrun.
                await self._execute_tools(run, messages, tool_calls, lambda: True)
            if budget is not None and self._enforce_budget(
                run, budget, elapsed_duration=elapsed_duration()
            ):
                return run
            if refused:
                run.status = RunStatus.failed
                break
            if not tool_calls:
                run.status = RunStatus.completed
                break
            await self._execute_tools(
                run,
                messages,
                tool_calls,
                None if budget is None else exhausted,
            )
            if budget is not None and self._enforce_budget(
                run, budget, elapsed_duration=elapsed_duration()
            ):
                return run
            if autosaver is not None:
                autosaver.maybe_save(run)
        else:
            run.status = RunStatus.failed
            run.add_step(StepKind.error, {"text": "Max steps reached"})
        return run
