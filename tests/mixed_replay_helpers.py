"""Fixtures for the 0.97 mixed-replay tests: a recorded incident and its live code."""

from __future__ import annotations

from pathlib import Path

from opentine.core import Run, RunStatus, StepKind

FIXTURES = Path(__file__).parent / "fixtures" / "mixed_replay"
FIXED = FIXTURES / "incident_fixed.py"
UNFIXED = FIXTURES / "incident_unfixed.py"
USER = {"role": "user", "content": "total the cart"}


def incident(path: Path) -> Run:
    """The recorded incident: the cart's prices are '3.5,4' and the parser choked."""
    run = Run(model_info="fixture-model")
    call = {"id": "toolu_rec_1", "name": "prices", "arguments": {"cart": "c1"}}
    run.add_step(StepKind.model, inputs={"messages": [USER]}, outputs={"tool_calls": [call]})
    run.add_step(StepKind.tool, inputs={"name": "prices", "arguments": {"cart": "c1"}},
                 outputs={"prices": "3.5,4"}, tool_info={"name": "prices"})  # fmt: skip
    tool_turn = {"role": "tool", "tool_use_id": "toolu_rec_1", "content": "3.5,4"}
    run.add_step(StepKind.model, inputs={"messages": [USER, tool_turn]},
                 outputs={"text": "The total is 7.50"})  # fmt: skip
    run.add_step(StepKind.error, inputs={"stage": "parse"},
                 error={"type": "ValueError", "message": "invalid literal for int()"})  # fmt: skip
    run.status = RunStatus.failed
    run.save(path)
    return run


def write_code(path: Path, body: str) -> Path:
    path.write_bytes(body.encode("utf-8"))
    return path


def rebuild(run: Run, mutate) -> Run:
    """A copy of *run* with each step passed through ``mutate(index, fields) -> fields``.

    Used to forge mixed runs: the copy is re-addressed (step ids recomputed), as a
    forger rewriting a run would have to do; it keeps the metadata it is given.
    """
    out = Run(model_info=run.model_info, metadata=dict(run.metadata))
    for index, step in enumerate(run.steps):
        fields = {"kind": step.kind, "inputs": step.inputs, "outputs": step.outputs,
                  "tool_info": dict(step.tool_info), "error": step.error,
                  "model_info": step.model_info}  # fmt: skip
        fields = mutate(index, fields)
        if fields is not None:
            out.add_step(**fields)
    out.status = run.status
    return out


def chain_source(path: Path, calls: int) -> Run:
    """A recorded run of *calls* ``lookup`` tool calls with distinct arguments."""
    run = Run(model_info="fixture-model")
    for i in range(calls):
        run.add_step(StepKind.tool, inputs={"name": "lookup", "arguments": {"i": i}},
                     outputs={"value": f"value-{i}"}, tool_info={"name": "lookup"})  # fmt: skip
    run.status = RunStatus.completed
    run.save(path)
    return run


CHAIN_CODE = """
from opentine._mixed_faults import InjectedFault


def run(boundary):
    seen = []
    for i in range(CALLS):
        try:
            seen.append(boundary.tool("lookup", {"i": i})["value"])
        except InjectedFault as fault:
            seen.append(fault.kind)
        except KeyError:
            seen.append("drifted")
    return {"seen": seen}
"""


def chain_code(path: Path, calls: int) -> Path:
    return write_code(path, CHAIN_CODE.replace("CALLS", str(calls)))
