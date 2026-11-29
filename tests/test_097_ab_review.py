"""0.97 review: harness function binding, duplicate keys and ambiguous export decisions."""

from __future__ import annotations

from pathlib import Path

import pytest

from opentine import _experiment as exp
from opentine import _harness_ab as ab
from opentine import _harness_ab_check as abc
from opentine import _sandbox_violations as sv

FIX = Path(__file__).parent / "fixtures" / "harness_ab"
PINNED = {"status": "pinned", "roles": {}}


def _two_funcs(tmp_path: Path) -> Path:
    path = tmp_path / "h.py"
    text = "def low(doc, seed):\n    return 0.1\n\n\ndef high(doc, seed):\n    return 0.9\n"
    path.write_bytes(text.encode("utf-8"))
    return path


def test_a_record_for_other_functions_of_the_same_files_is_a_harness_mismatch(tmp_path):
    h = _two_funcs(tmp_path).as_posix()
    from tests.promote_helpers import key

    doc = ab.run(f"{h}:low", f"{h}:high", FIX / "eval.json")
    doc = ab.sign(doc, key("b7" * 32), at="2027-04-02T10:00:00Z")
    found = abc.check(doc, eval_path=FIX / "eval.json", harness=[f"{h}:low", f"{h}:low"],
                      pinned=PINNED)  # fmt: skip
    assert "fail:experiment.ab-harness-mismatch" in {f["code"] for f in found}
    good = abc.check(doc, eval_path=FIX / "eval.json", harness=[f"{h}:low", f"{h}:high"],
                     pinned=PINNED)  # fmt: skip
    assert "fail:experiment.ab-harness-mismatch" not in {f["code"] for f in good}


@pytest.mark.parametrize("text", [b'{"a": 1, "a": 2}', b'{"a": NaN}', b'{"a": Infinity}'])
def test_a_record_with_a_repeated_key_or_a_non_finite_number_is_refused(tmp_path, text):
    (tmp_path / "r.json").write_bytes(text)
    with pytest.raises(ValueError):
        exp.load(tmp_path / "r.json")


def test_an_srt_line_with_a_repeated_decision_key_is_refused():
    line = (b'{"decision": "deny", "operation": "network-connect", "run": "r", '
            b'"target": "x:443", "time": "t", "decision": "allow"}\n')  # fmt: skip
    with pytest.raises(ValueError):
        sv.parse("srt", line)


@pytest.mark.parametrize("decision", ["Deny", "DENY", " deny", "denied", None, 1])
def test_an_srt_decision_that_is_not_allow_or_deny_is_refused(decision):
    import json

    event = {"decision": decision, "operation": "file-write", "run": "r", "target": "/x",
             "time": "t"}  # fmt: skip
    with pytest.raises(ValueError, match="decision"):
        sv.parse("srt", json.dumps(event).encode("utf-8"))


def test_an_agents_sdk_export_with_a_repeated_key_is_refused():
    raw = b'{"run_id": "r", "events": [], "run_id": "other"}'
    with pytest.raises(ValueError):
        sv.parse("agents-sdk", raw)
