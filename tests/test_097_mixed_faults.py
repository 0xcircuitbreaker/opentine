"""0.97: seeded fault injection at tool boundaries, and the seed re-roll adversary."""

from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _experiment
from opentine import _mixed_faults as faults
from opentine._mixed_check import check
from opentine._mixed_replay import FAULT, run_mixed
from opentine.core import StepKind
from tests.mixed_replay_helpers import chain_code, chain_source, rebuild

CALLS = 24
AUTHOR = Ed25519PrivateKey.from_private_bytes(b"\x41" * 32)
AT = "2026-11-20T10:00:00Z"
SEED = 1234


def _seed_source(seed: int) -> dict:
    """A signed manifest committing *seed* first, as a mixed run records it."""
    draft = {"convention": _experiment.CONVENTION, "experiment": "faults", "seeds": [seed],
             "hypothesis": "h", "code_digest": "sha256:" + "a" * 64, "container_digest": None,
             "model": {"id": "m", "version": "1"}, "sampling": {}, "data": [],
             "compute": {"usd": None, "gpu_hours": None, "tokens": None}, "results": [],
             "conclusion": "c", "created_at": AT}  # fmt: skip
    doc = _experiment.sign(draft, AUTHOR, at=AT)
    return {"kind": "manifest", "digest": _experiment.digest(doc), "signer": doc["signer"],
            "manifest_b64": base64.b64encode(_experiment.dump(doc)).decode("ascii")}  # fmt: skip


def _inject(seed: int, *texts: str) -> dict:
    specs = [faults.parse_spec(t) for t in texts]
    return {"specs": specs, "seed": seed, "commitment": faults.commitment(seed, specs),
            "seed_source": _seed_source(seed)}  # fmt: skip


@pytest.fixture
def chain(tmp_path):
    return chain_source(tmp_path / "s.tine", CALLS), chain_code(tmp_path / "c.py", CALLS)


def test_spec_grammar():
    assert faults.parse_spec("timeout@tool:search~0.5") == {
        "kind": "timeout",
        "tool": "search",
        "p": "0.5",
    }
    assert faults.parse_spec("schema-drift@tool:*")["p"] == "1"
    for bad in ("crash@tool:x", "timeout@model", "timeout@tool:x~0", "timeout@tool:x~1.5",
                "timeout@tool:x~abc", "timeout@tool:a:b"):  # fmt: skip
        with pytest.raises(faults.FaultSpecError):
            faults.parse_spec(bad)
    for bad in (-1, True, 1 << 63, "7"):
        with pytest.raises(faults.FaultSpecError):
            faults.check_seed(bad)


def test_injected_faults_are_recorded_and_recomputable_from_seed_and_spec(chain):
    source, code = chain
    inject = _inject(SEED, "timeout@tool:lookup~0.25", "partial@tool:lookup~0.25")
    mixed = run_mixed(source, code, ["tool:lookup"], inject)
    record = mixed.metadata["mixed_replay"]
    kinds = {f["kind"] for f in record["faults"]}
    assert kinds == {"timeout", "partial"}  # this committed seed fires both
    assert record["faults"] == faults.recompute(SEED, inject["specs"], ["lookup"] * CALLS)
    seen = mixed.steps[-1].outputs["result"]["seen"]
    for fault in record["faults"]:
        expected = "timeout" if fault["kind"] == "timeout" else "val"
        assert seen[fault["call"]].startswith(expected)
    tools = [s for s in mixed.steps if s.kind == StepKind.tool]
    assert [s.tool_info.get(FAULT, {}).get("kind") for s in tools if FAULT in s.tool_info] == [
        f["kind"] for f in record["faults"]
    ]
    assert check(mixed, source) == []


def test_the_same_seed_gives_the_same_faults_and_another_seed_others(chain):
    source, code = chain
    spec = "rate-limit@tool:*~0.5"
    first = run_mixed(source, code, ["tool:lookup"], _inject(SEED, spec))
    again = run_mixed(source, code, ["tool:lookup"], _inject(SEED, spec))
    other = run_mixed(source, code, ["tool:lookup"], _inject(SEED + 1, spec))
    faults_of = [r.metadata["mixed_replay"]["faults"] for r in (first, again, other)]
    assert faults_of[0] == faults_of[1] and faults_of[0] != faults_of[2]


def test_schema_drift_renames_the_response_keys(chain):
    source, code = chain
    mixed = run_mixed(source, code, ["tool:lookup"], _inject(SEED, "schema-drift@tool:lookup"))
    assert mixed.steps[-1].outputs["result"]["seen"] == ["drifted"] * CALLS
    assert check(mixed, source) == []


# ---- seed re-roll adversary ----------------------------------------------- #


def _rerolled_seed(specs: list[dict], pattern: list[dict]) -> int:
    """The first seed after SEED whose faults differ from *pattern* (deterministic)."""
    for seed in range(SEED + 1, SEED + 1000):
        if faults.recompute(seed, specs, ["lookup"] * CALLS) != pattern:
            return seed
    raise AssertionError("no seed differs")


def test_a_rerolled_seed_is_a_finding_even_with_a_matching_commitment(chain):
    source, code = chain
    inject = _inject(SEED, "timeout@tool:lookup~0.3")
    mixed = run_mixed(source, code, ["tool:lookup"], inject)
    record = mixed.metadata["mixed_replay"]
    seed = _rerolled_seed(inject["specs"], record["faults"])
    for commitment in (inject["commitment"], faults.commitment(seed, inject["specs"])):
        forged = rebuild(mixed, lambda i, f: f)
        forged.metadata["mixed_replay"] = {
            **record,
            "inject": {**inject, "seed": seed, "commitment": commitment},
        }
        problems = check(forged, source)
        assert any("seed and specs give" in p for p in problems), problems
    stale = rebuild(mixed, lambda i, f: f)
    stale.metadata["mixed_replay"] = {
        **record,
        "inject": {**inject, "commitment": "sha256:" + "0" * 64},
    }
    assert any("seed commitment" in p for p in check(stale, source))


def test_a_dropped_or_added_fault_is_a_finding(chain):
    source, code = chain
    mixed = run_mixed(source, code, ["tool:lookup"], _inject(SEED, "partial@tool:lookup~0.3"))
    first = mixed.metadata["mixed_replay"]["faults"][0]["call"]
    tools = [i for i, s in enumerate(mixed.steps) if s.kind == StepKind.tool]

    def drop(i, f):
        if i == tools[first]:
            info = {k: v for k, v in f["tool_info"].items() if k != FAULT}
            return {**f, "tool_info": info}
        return f

    assert any("seed and specs give" in p for p in check(rebuild(mixed, drop), source))
    clean = run_mixed(source, code, ["tool:lookup"])
    assert clean.metadata["mixed_replay"]["faults"] == []

    def add(i, f):
        if i == tools[0]:
            return {**f, "tool_info": {**f["tool_info"], FAULT: {"kind": "partial", "call": 0}}}
        return f

    assert any("names no seed" in p for p in check(rebuild(clean, add), source))
