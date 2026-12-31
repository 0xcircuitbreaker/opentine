"""0.95: in-toto test-result and SVR exports never claim a pass the verdicts do not hold."""

from __future__ import annotations

import hashlib
import json

import pytest

from opentine import _intoto_results as results
from opentine import schemas as _schemas
from opentine.promotion import _decision
from tests.exports_helpers import SEEDS, an_eval, key, resign, statement_of, tine, world
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import AT, RUN_A, fingerprint

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
SCORER = fingerprint(SEEDS["scorer"])


def _result(capsys, folder: str, *extra: str) -> tuple[int, str]:
    code, out, _err = tine(capsys, "export", "test-result", folder, "--repo", "r", *extra)
    return code, out


def test_an_all_passing_eval_is_passed_and_verifies(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    an_eval(tmp_path / "ev", RUN_A)
    code, out = _result(capsys, "ev", "--key", "scorer.key")
    assert code == 0
    statement = statement_of(out)
    assert statement["predicateType"] == results.TEST_RESULT
    predicate = statement["predicate"]
    assert predicate["result"] == "PASSED" and predicate["failedTests"] == []
    assert len(predicate["passedTests"]) == 4
    assert {s["name"] for s in statement["subject"]} >= {RUN_A}
    (tmp_path / "t.jsonl").write_bytes(out.encode("utf-8"))
    code, out = _result(capsys, "ev", "--verify", "t.jsonl", "--json")
    assert code == 0 and json.loads(out)["signer"] == SCORER  # a pinned scorer key
    assert _schemas.validate_output(json.loads(out)) == []


def test_any_failed_item_makes_the_result_failed(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    an_eval(tmp_path / "ev", RUN_A, passing=lambda i: i != 2)
    code, out = _result(capsys, "ev", "--key", "runner.key")
    predicate = statement_of(out)["predicate"]
    assert code == 0 and predicate["result"] == "FAILED"
    assert predicate["failedTests"] == ["main-002"] and "main-002" not in predicate["passedTests"]


def test_a_forged_pass_reads_as_failed(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    folder = an_eval(tmp_path / "ev", RUN_A, passing=lambda i: i != 1)
    lines = (folder / "verdicts.jsonl").read_bytes().split(b"\n")
    row = json.loads(lines[1])
    row["score"], row["passed"] = "1", True  # flipped without the signer's key
    lines[1] = json.dumps(row).encode("utf-8")
    (folder / "verdicts.jsonl").write_bytes(b"\n".join(lines))
    found = results.outcome(folder)
    assert not found["all_passed"] and "line:2" in found["failed"]
    assert "main-001" not in found["passed"]
    code, out = _result(capsys, "ev", "--key", "runner.key")
    assert code == 0 and statement_of(out)["predicate"]["result"] == "FAILED"


def test_verify_refuses_an_unpinned_signer_and_a_changed_eval(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    folder = an_eval(tmp_path / "ev", RUN_A)
    _code, out = _result(capsys, "ev", "--key", "stranger.key")
    (tmp_path / "t.jsonl").write_bytes(out.encode("utf-8"))
    code, text = _result(capsys, "ev", "--verify", "t.jsonl", "--json")
    assert code != 0 and json.loads(text)["reason"] == "export.untrusted"
    code, text = _result(capsys, "ev", "--verify", "t.jsonl", "--pin",
                         fingerprint(SEEDS["stranger"]), "--json")  # fmt: skip
    assert code == 0, text
    # a stranger re-signing a PASSED claim over a failing eval: the recompute disagrees
    an_eval(tmp_path / "bad", RUN_A, passing=lambda i: i > 0)
    claim = statement_of(out)
    (tmp_path / "f.jsonl").write_bytes(resign(claim, key("scorer")))
    code, text = _result(capsys, "bad", "--verify", "f.jsonl", "--json")
    assert code != 0 and json.loads(text)["reason"] == "export.mismatch"
    assert folder.is_dir()


def _promotion(tmp_path, folder, action="promote"):
    raw = (folder / "verdicts.jsonl").read_bytes()
    found = results.outcome(folder)
    claim = {"action": action, "label": "prod", "candidate": RUN_A,
             "inputs": [{"uri": f"eval:{found['eval']}",
                         "digest": {"sha256": hashlib.sha256(raw).hexdigest()}}]}  # fmt: skip
    decision = _decision(key("scorer"), RUN_A, claim, AT)
    (tmp_path / "decision.json").write_bytes(json.dumps(decision).encode("utf-8"))
    return decision


def test_svr_names_the_label_and_only_passing_cited_evals(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    good = an_eval(tmp_path / "ev", RUN_A)
    _promotion(tmp_path, good)
    code, out, err = tine(capsys, "export", "svr", "decision.json", "--eval", "ev", "--key",
                          "scorer.key", "--repo", "r")  # fmt: skip
    assert code == 0, err
    statement = statement_of(out)
    assert statement["predicateType"] == results.SVR
    assert statement["subject"][0]["name"] == RUN_A
    found = results.outcome(good)
    assert statement["predicate"]["properties"] == [
        f"opentine.eval-passed:{found['eval']}",
        "opentine.promoted:labels/prod",
    ]
    assert statement["predicate"]["timeVerified"] == AT
    code, out, _ = tine(capsys, "export", "svr", "decision.json", "--eval", "ev", "--key",
                        "scorer.key", "--repo", "r", "--json")  # fmt: skip
    assert code == 0 and RUN_A in out
    # a cited eval with a failed item is listed as cited, never as passed
    mixed = an_eval(tmp_path / "mixed", RUN_A, passing=lambda i: i != 0)
    _promotion(tmp_path, mixed)
    code, out, _ = tine(capsys, "export", "svr", "decision.json", "--eval", "mixed",
                        "--key", "scorer.key", "--repo", "r")  # fmt: skip
    props = statement_of(out)["predicate"]["properties"]
    assert code == 0 and not any(p.startswith("opentine.eval-passed") for p in props)
    # an eval the decision does not cite
    code, out, _ = tine(capsys, "export", "svr", "decision.json", "--eval", "ev", "--key",
                        "scorer.key", "--repo", "r", "--json")  # fmt: skip
    assert code == 1 and json.loads(out)["reason"] == "svr.eval-mismatch"


def test_svr_refuses_a_revert_and_a_forged_decision(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    folder = an_eval(tmp_path / "ev", RUN_A)
    _promotion(tmp_path, folder, action="revert")
    code, out, _ = tine(capsys, "export", "svr", "decision.json", "--key", "scorer.key",
                        "--repo", "r", "--json")  # fmt: skip
    assert code == 1 and json.loads(out)["reason"] == "svr.not-promoted"
    decision = _promotion(tmp_path, folder)
    decision["claim"]["label"] = "elsewhere"  # edited after signing
    (tmp_path / "decision.json").write_bytes(json.dumps(decision).encode("utf-8"))
    code, out, _ = tine(capsys, "export", "svr", "decision.json", "--key", "scorer.key",
                        "--repo", "r", "--json")  # fmt: skip
    assert code == 1 and json.loads(out)["reason"] == "svr.decision-invalid"
