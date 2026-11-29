"""Mixed (cut-point) replay (0.97): recorded boundaries served, new code live.

``tine replay SOURCE --serve-recorded model,tool:NAME --live code:PATH`` loads
PATH and calls its ``run(boundary)``. The code asks for model calls with
``boundary.model(request)`` and for tool calls with
``boundary.tool(name, arguments, impl=None)``. A served boundary is answered
from SOURCE's recording (:mod:`opentine._mixed_match`); a tool that is not
served runs ``impl(arguments)`` live; a model that is not served is refused,
since this release runs no live model. An unmatched request is refused and the
mixed run is not written.

The result is a **new run** with a fresh id. It is never a ``replay/v1``
replay of SOURCE and carries no ``replay`` metadata: its run metadata holds the
``opentine.replay.mixed`` record (source run, cut, code digest, fault seed and
specs) and every served step's ``tool_info`` holds ``opentine.replay.served``
(source run, source step oid, request key). ``tool_info`` is part of the step
id, so a claim is bound into the step it describes. Faults injected at tool
boundaries (:mod:`opentine._mixed_faults`) are recorded the same way under
``opentine.replay.fault``. :mod:`opentine._mixed_check` re-checks it all
against SOURCE. The code runs in this process: this is not a sandbox.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
from pathlib import Path
from typing import Any

from opentine import _mixed_faults as faults
from opentine._canon import _jsonable
from opentine._mixed_match import Pool, Unmatched
from opentine.core import Run, RunStatus, StepKind

CONVENTION = "opentine.replay.mixed"
SERVED = "opentine.replay.served"
FAULT = "opentine.replay.fault"
LIVE = ("code",)
MAX_CODE_BYTES = 4_000_000


class MixedReplayError(ValueError):
    """The mixed run cannot be produced; nothing is written."""


class Boundary:
    """What the live code may call. Each call records exactly one step."""

    def __init__(self, engine: _Engine) -> None:
        self._engine = engine

    def model(self, request: dict[str, Any]) -> dict[str, Any]:
        return self._engine.model(request)

    def tool(self, name: str, arguments: dict[str, Any], impl: Any = None) -> dict[str, Any]:
        return self._engine.tool(name, arguments, impl)


class _Engine:
    def __init__(self, source: Run, serve: list[str], record: dict[str, Any]) -> None:
        self.source = source
        self.pool = Pool(source, serve)
        inject = record.get("inject") or {}
        self.specs = list(inject.get("specs") or [])
        self.seed = inject.get("seed")
        self.calls = 0
        self.faults: list[dict[str, Any]] = []
        self.served = 0
        self.run = Run(model_info=source.model_info, user_prompt=source.user_prompt,
                       system_prompt=source.system_prompt,
                       metadata={"mixed_replay": record})  # fmt: skip

    def _served(self, key: str, step: Any) -> dict[str, Any]:
        self.served += 1
        return {"source_run": self.source.id, "source_step": step.id, "request": key}

    def model(self, request: Any) -> dict[str, Any]:
        if not isinstance(request, dict):
            raise MixedReplayError("boundary.model takes a request object")
        if not self.pool.covers("model"):
            raise MixedReplayError("model is not served and no live model is configured")
        key, step = self.pool.take("model", request)
        self.run.add_step(StepKind.model, inputs=request, outputs=step.outputs,
                          model_info=step.model_info, provider=step.provider,
                          tool_info={SERVED: self._served(key, step)})  # fmt: skip
        return copy.deepcopy(step.outputs)

    def tool(self, name: Any, arguments: Any, impl: Any) -> dict[str, Any]:
        if not isinstance(name, str) or not name or not isinstance(arguments, dict):
            raise MixedReplayError("boundary.tool takes a tool name and an arguments object")
        boundary, index = f"tool:{name}", self.calls
        self.calls += 1
        inputs = {"name": name, "arguments": arguments}
        info: dict[str, Any] = {"name": name}
        kind = faults.decide(self.seed, self.specs, index, name) if self.specs else None
        if kind is not None:
            info[FAULT] = {"kind": kind, "call": index}
            self.faults.append({"call": index, "tool": name, "kind": kind})
        if kind in faults.RAISING:
            self.run.add_step(StepKind.tool, inputs=inputs, tool_info=info,
                              error=faults.error_of(kind))  # fmt: skip
            raise faults.InjectedFault(kind, name)
        if self.pool.covers(boundary):
            key, step = self.pool.take(boundary, inputs)
            outputs = step.outputs
            info[SERVED] = self._served(key, step)
        elif impl is None:
            raise MixedReplayError(f"{boundary} is not served and the code gave no implementation")
        else:
            value = _jsonable(impl(copy.deepcopy(arguments)))
            outputs = value if isinstance(value, dict) else {"result": value}
            info["live"] = True
        if kind is not None:
            outputs = faults.alter(kind, outputs)
        self.run.add_step(StepKind.tool, inputs=inputs, outputs=outputs, tool_info=info)
        return copy.deepcopy(outputs)


def _load_entry(path: Path, digest: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"_tine_mixed_{digest[:16]}", path)
    if spec is None or spec.loader is None:
        raise MixedReplayError(f"cannot load live code {path.as_posix()}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    entry = getattr(module, "run", None)
    if not callable(entry):
        raise MixedReplayError(f"{path.as_posix()} defines no run(boundary)")
    return entry


def mixed_record(source: Run, serve: list[str], code_sha256: str,
                 inject: dict[str, Any] | None) -> dict[str, Any]:  # fmt: skip
    """The run-level claim, fixed before the live code starts."""
    return {"convention": CONVENTION, "source_run": source.id,
            "cut": {"serve": list(serve), "live": list(LIVE)},
            "code_sha256": code_sha256, "inject": inject, "faults": [], "served": 0}  # fmt: skip


def run_mixed(source: Run, code: str | Path, serve: list[str],
              inject: dict[str, Any] | None = None) -> Run:  # fmt: skip
    """The new run: SOURCE's *serve* boundaries served, the code at *code* live."""
    if not serve:
        raise MixedReplayError("--serve-recorded names no boundary")
    path = Path(code)
    try:
        body = path.read_bytes()
    except OSError as exc:
        raise MixedReplayError(f"cannot read live code {path.as_posix()}: {exc}") from exc
    if len(body) > MAX_CODE_BYTES:
        raise MixedReplayError("live code is larger than 4 MB")
    digest = hashlib.sha256(body).hexdigest()
    record = mixed_record(source, serve, digest, inject)
    engine = _Engine(source, serve, record)
    entry = _load_entry(path, digest)
    try:
        result = entry(Boundary(engine))
    except (MixedReplayError, Unmatched):
        raise
    except Exception as exc:  # the live code failed: that is the run's outcome
        error = {"type": type(exc).__name__, "message": str(exc)[:2000]}
        engine.run.add_step(StepKind.error, inputs={"stage": "live-code"}, error=error)
        engine.run.status = RunStatus.failed
    else:
        value = _jsonable(result)
        engine.run.add_step(StepKind.done, inputs={"stage": "live-code"},
                            outputs={"result": value})  # fmt: skip
        failed = isinstance(value, dict) and value.get("ok") is False
        engine.run.status = RunStatus.failed if failed else RunStatus.completed
    record["faults"] = engine.faults
    record["served"] = engine.served
    return engine.run


__all__ = ["CONVENTION", "FAULT", "LIVE", "SERVED", "Boundary", "MixedReplayError",
           "mixed_record", "run_mixed"]  # fmt: skip
