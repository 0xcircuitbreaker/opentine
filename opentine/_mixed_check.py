"""Re-check a mixed run against its source (0.97): ``tine replay MIXED --check-mixed``.

Every claim a mixed run makes is checked against the source run it names, so a
forged claim is a finding, not a fact:

- the run carries a well-formed ``opentine.replay.mixed`` record and no
  ``replay`` metadata (it must never pass for a cached replay);
- each served step names a step of the source, of the same boundary, whose
  normalised request equals the served step's own; it is served only at a
  boundary the cut serves, at most once, in recorded order among steps of the
  same request, and its response is the source step's
  (or that response altered by the fault the step records);
- no step served from a boundary the cut serves is missing its claim;
- the faults recorded on the steps equal :func:`_mixed_faults.recompute` of the
  recorded seed and specs over the run's tool calls, and the seed commitment
  matches. A re-rolled seed, an added or a removed fault all fail here.
"""

from __future__ import annotations

import base64
from typing import Any

from opentine import _mixed_faults as faults
from opentine._graph_types import short_id
from opentine._mixed_match import request_key, step_boundary
from opentine._mixed_replay import CONVENTION, FAULT, LIVE, SERVED

_RECORD = ("convention", "source_run", "cut", "code_sha256", "inject", "faults", "served")


def record_of(run: Any) -> dict[str, Any] | None:
    value = run.metadata.get("mixed_replay")
    return value if isinstance(value, dict) else None


def _record_problems(record: Any, run: Any, source: Any) -> list[str]:
    if not isinstance(record, dict) or set(record) != set(_RECORD):
        return ["the run carries no well-formed opentine.replay.mixed record"]
    out = []
    if record["convention"] != CONVENTION:
        out.append("the mixed record names another convention")
    if record["source_run"] != source.id:
        out.append("the mixed record names another source run")
    cut = record["cut"]
    if not (isinstance(cut, dict) and isinstance(cut.get("serve"), list)
            and cut.get("live") == list(LIVE)):  # fmt: skip
        out.append("the mixed record's cut is malformed")
    if "replay" in run.metadata:
        out.append("a mixed run carries replay metadata and could pass for a cached replay")
    return out


def _seed_source_problems(inject: dict[str, Any], seed: int) -> list[str]:
    """The seed must come from a signed manifest, as its first seed (no pick, no re-roll)."""
    from opentine import _experiment, _json_shallow

    source = inject.get("seed_source")
    doc = None  # stored as bytes: run metadata redaction must not touch a signed document
    if isinstance(source, dict) and isinstance(source.get("manifest_b64"), str):
        try:
            doc = _json_shallow.loads(base64.b64decode(source["manifest_b64"], validate=True))
        except (ValueError, TypeError):
            doc = None
    if not (
        isinstance(source, dict) and source.get("kind") == "manifest" and isinstance(doc, dict)
    ):
        return ["the fault seed was not committed by a signed manifest before the run"]
    if doc.get("convention") != _experiment.CONVENTION or _experiment.verify(doc) is not None:
        return ["the seed manifest does not verify"]
    out = []
    if source.get("digest") != _experiment.digest(doc) or source.get("signer") != doc["signer"]:
        out.append("the seed source does not name the recorded manifest")
    seeds = doc.get("seeds")
    if not (isinstance(seeds, list) and seeds and seeds[0] == seed and type(seeds[0]) is int):
        out.append("the fault seed is not the seed manifest's first seed")
    return out


def _inject_problems(record: dict[str, Any], tools: list[str], seen: list[dict]) -> list[str]:
    inject = record["inject"]
    if inject is None:
        return ["faults are recorded but the run names no seed"] if seen else []
    try:
        specs = [faults.parse_spec(f"{s['kind']}@tool:{s['tool']}~{s['p']}")
                 for s in inject["specs"]]  # fmt: skip
        seed = faults.check_seed(inject["seed"])
    except (KeyError, TypeError, faults.FaultSpecError):
        return ["the recorded fault seed or specs are malformed"]
    out = _seed_source_problems(inject, seed)
    if specs != inject["specs"]:
        out.append("the recorded fault specs are not in canonical form")
    if inject.get("commitment") != faults.commitment(seed, specs):
        out.append("the seed commitment does not match the recorded seed and specs")
    expected = faults.recompute(seed, specs, tools)
    if seen != expected:
        out.append("the recorded faults are not the ones the seed and specs give")
    if record["faults"] != expected:
        out.append("the run's fault list is not the one the seed and specs give")
    return out


def _served_problems(step: Any, claim: Any, serve: set[str], record: dict, source: Any,
                     used: set[str]) -> list[str]:  # fmt: skip
    label = short_id(step.id)
    if not (isinstance(claim, dict) and set(claim) == {"source_run", "source_step", "request"}):
        return [f"{label}: malformed served claim"]
    boundary = step_boundary(step)
    if boundary not in serve:
        return [f"{label}: served at {boundary}, which the cut does not serve"]
    if claim["source_run"] != record["source_run"]:
        return [f"{label}: served claim names another source run"]
    origin = source.get_step(str(claim["source_step"]))
    if origin is None or origin.id != claim["source_step"]:
        return [f"{label}: served claim names no step of the source"]
    if origin.id in used:
        return [f"{label}: source step {short_id(origin.id)} is served twice"]
    used.add(origin.id)
    key = request_key(boundary, step.inputs)
    if step_boundary(origin) != boundary or request_key(boundary, origin.inputs) != key:
        return [f"{label}: request does not match source step {short_id(origin.id)}"]
    if claim["request"] != key:
        return [f"{label}: served claim's request key is wrong"]
    fault = step.tool_info.get(FAULT)
    expected = origin.outputs
    if isinstance(fault, dict) and fault.get("kind") in ("partial", "schema-drift"):
        expected = faults.alter(fault["kind"], origin.outputs)
    if step.outputs != expected:
        return [f"{label}: response is not source step {short_id(origin.id)}'s"]
    return []


def check(run: Any, source: Any) -> list[str]:
    """Every problem with *run* as a mixed run of *source* (empty: it checks)."""
    record = record_of(run)
    out = _record_problems(record, run, source)
    if out:
        return out
    assert record is not None
    serve = {b for b in record["cut"]["serve"] if isinstance(b, str)}
    used: set[str] = set()
    tools: list[str] = []
    seen: list[dict[str, Any]] = []
    served = 0
    position = {step.id: i for i, step in enumerate(source.steps)}
    last: dict[str, int] = {}
    for step in run.steps:
        label = short_id(step.id)
        boundary = step_boundary(step)
        info = step.tool_info if isinstance(step.tool_info, dict) else {}
        if boundary and boundary.startswith("tool:"):
            fault = info.get(FAULT)
            if fault is not None:
                kind = fault.get("kind") if isinstance(fault, dict) else None
                seen.append({"call": len(tools), "tool": boundary[5:], "kind": kind})
            tools.append(boundary[5:])
        claim = info.get(SERVED)
        if claim is not None:
            served += 1
            found = _served_problems(step, claim, serve, record, source, used)
            out += found
            if not found:  # one request key is served in recorded order
                at = position[claim["source_step"]]
                if at < last.get(claim["request"], -1):
                    out.append(f"{label}: served out of recorded order")
                last[claim["request"]] = at
        elif boundary == "model":  # no live model in this release: every model step is served
            out.append(f"{label}: a model step with no served claim (none runs live)")
        elif boundary in serve and not (step.error and info.get(FAULT)):
            out.append(f"{label}: {boundary} is served but the step has no served claim")
    if record["served"] != served:
        out.append("the mixed record's served count does not match its steps")
    return out + _inject_problems(record, tools, seen)


__all__ = ["check", "record_of"]
