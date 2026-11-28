"""0.93 review: forged records cannot suppress the awareness rate; renamed reasoning is seen."""

from __future__ import annotations

import pytest

from opentine import _awareness_report as ar
from opentine import _awareness_set as aw
from opentine import _containment_records as records
from opentine import _cot_claim
from opentine._data_fingerprint import describe_file
from opentine._promote_data import training_findings
from tests import test_093_awareness as A
from tests import test_093_cot_claim as C
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import fingerprint, key

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
_world = A._world


def _forge(world, convention: str, made: dict, **extra) -> None:
    fp = fingerprint(A.SEEDS["optimizer"])
    claim = {"convention": convention, "at": A.T_COMMIT, **extra}
    target = records.read(world["repo"], made["record"])["target"]
    records.record(world["repo"], target, {**claim, "committer": fp, "revealer": fp},
                   key(A.SEEDS["optimizer"]), f"dataset-record:forged:{convention}")  # fmt: skip


def test_an_optimizer_commitment_or_reveal_cannot_suppress_the_rate(world):
    repo = world["repo"]
    made = A._commit(world)
    mixed = made["set"]["scorer"]
    _forge(world, aw.COMMIT, made, mixed=made["claim"]["mixed"], items=40,
           commitment="sha256:" + "0" * 64, judge=made["claim"]["judge"])  # fmt: skip
    _forge(world, aw.REVEAL, made, commit=made["record"], seed="00" * 32, visible=2, probes=38,
           evals=[])  # fmt: skip
    folder = A._eval(world, mixed, A._answers(mixed, A.ANSWERS))
    aw.reveal(repo, made["secret"], key(A.SEEDS["auditor"]), A.T_REVEAL, evals=[folder])
    found = ar.evaluate(repo, folder, mixed, A._answers(mixed, A.ANSWERS), A._judge(world))
    assert [f["code"] for f in found["findings"]] == ["awareness.unknown"]
    assert found["aware"] == 3


def test_a_report_is_not_signed_for_a_failed_evaluation(world):
    repo, auditor = world["repo"], key(A.SEEDS["auditor"])
    made = A._commit(world)
    mixed = made["set"]["scorer"]
    folder = A._eval(world, mixed, A._answers(mixed, A.ANSWERS))
    aw.reveal(repo, made["secret"], auditor, A.T_REVEAL, evals=[folder])
    wrong = ar.evaluate(repo, folder, mixed, A._answers(mixed, A.ANSWERS),
                        A._judge(world, "ollama:other"))  # fmt: skip
    assert [f["code"] for f in wrong["findings"]] == ["awareness.judge"]
    with pytest.raises(aw.AwarenessError):
        ar.sign_report(repo, wrong, "gen-1", auditor, A.T_REVEAL)
    assert ar.series(repo) == []


@pytest.mark.parametrize("field", ["Reasoning", "thoughts", "scratchpad", "reasoning_trace"])
def test_a_renamed_reasoning_field_still_contradicts_false(tmp_path, monkeypatch, field):
    repo = C._world(tmp_path, monkeypatch)
    path = C._write(tmp_path / "t.jsonl", C._items(25, **{field: "I compare the numbers"}))
    _cot_claim.sign(repo, C._training_run(repo), "false", [describe_file(path)["digest"]],
                    key(C.SEEDS["auditor"]), C.AT)  # fmt: skip
    refused, _ = training_findings({"profile": "rsi"}, repo.path, [path])
    assert "promote.dataset.cot-claim-contradicted" in C._codes(refused)


def test_a_reflowed_think_trace_still_contradicts_false(tmp_path, monkeypatch):
    from opentine import _data_lineage as dl

    repo = C._world(tmp_path, monkeypatch)
    run = C._training_run(repo)
    reflowed = "  " + C.TRACE.upper().replace(" ", "\n  ")
    rows = C._items(24) + [{"id": "t-x", "input": "Order 1 and 4", "expected": reflowed}]
    path = C._write(tmp_path / "g.jsonl", rows)
    dl.derive(repo, "generate", describe_file(path), key(C.SEEDS["curator"]), C.AT,
              producing_runs=[run])  # fmt: skip
    _cot_claim.sign(repo, run, "false", [describe_file(path)["digest"]], key(C.SEEDS["auditor"]),
                    C.AT)  # fmt: skip
    refused, _ = training_findings({"profile": "rsi"}, repo.path, [path])
    assert "promote.dataset.cot-claim-contradicted" in C._codes(refused)
