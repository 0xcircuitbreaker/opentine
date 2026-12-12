"""0.99: score exports carry a link to the eval that proves each score, or refuse."""

from __future__ import annotations

import json

import pytest

from opentine import schemas as _schemas
from tests.exports_helpers import an_eval, tine, world
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import RUN_A

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
FORMATS = ("hf-eval-results", "eee")


def _export(capsys, fmt: str, *extra: str) -> tuple[int, str]:
    code, out, _err = tine(capsys, "exports", fmt, "--model", "org/model-1", "--repo", "r", *extra)
    return code, out


def _rows(fmt: str, doc: dict) -> list[dict]:
    return doc["results"] if fmt == "hf-eval-results" else doc["evaluation_results"]


@pytest.mark.parametrize("fmt", FORMATS)
def test_each_score_links_its_eval_and_verifies(tmp_path, monkeypatch, capsys, fmt):
    world(tmp_path, monkeypatch)
    an_eval(tmp_path / "ev", RUN_A, passing=lambda i: i != 2)
    code, out = _export(capsys, fmt, "--eval", "ev")
    assert code == 0, out
    doc = json.loads(out)
    (row,) = _rows(fmt, doc)
    link = row["verifiable_bundle"]
    assert link["bundle"].startswith("sha256:") and link["digest"].startswith("sha256:")
    assert "tine eval verify" in link["how_to_verify"] and doc["fields"] == "assumed"
    value = row["value"] if fmt == "hf-eval-results" else row["score_details"]["score"]
    assert value == 0.75
    (tmp_path / "out.json").write_bytes(out.encode("utf-8"))
    code, again = _export(capsys, fmt, "--eval", "ev")
    assert again == out  # deterministic
    code, text = _export(capsys, fmt, "--eval", "ev", "--verify", "out.json", "--json")
    assert code == 0 and json.loads(text)["verified"] is True, text
    assert _schemas.validate_output(json.loads(text)) == []
    code, text = _export(capsys, fmt, "--eval", "ev", "--output", "o.json", "--json")
    assert code == 0 and (tmp_path / "o.json").read_bytes() == out.encode("utf-8")
    assert _schemas.validate_output(json.loads(text)) == []


@pytest.mark.parametrize("fmt", FORMATS)
def test_a_score_the_bundle_does_not_support_is_refused(tmp_path, monkeypatch, capsys, fmt):
    """Unsupported-claim adversary: a claimed score, a forged verdict, an untrusted signer."""
    world(tmp_path, monkeypatch)
    folder = an_eval(tmp_path / "ev", RUN_A, passing=lambda i: i != 2)
    code, out = _export(capsys, fmt, "--eval", "ev")
    ident = _rows(fmt, json.loads(out))[0]["verifiable_bundle"]["bundle"]
    code, text = _export(capsys, fmt, "--eval", "ev", "--claim", f"{ident}=1", "--json")
    assert code == 1 and json.loads(text)["reason"] == "export.unsupported-score"
    assert _export(capsys, fmt, "--eval", "ev", "--claim", f"{ident}=0.75")[0] == 0
    lines = (folder / "verdicts.jsonl").read_bytes().split(b"\n")
    row = json.loads(lines[2])
    row["score"], row["passed"] = "1", True  # flipped without the signer's key
    lines[2] = json.dumps(row).encode("utf-8")
    (folder / "verdicts.jsonl").write_bytes(b"\n".join(lines))
    code, text = _export(capsys, fmt, "--eval", "ev", "--json")
    assert code == 1 and json.loads(text)["reason"] == "export.unsupported-score"


def test_no_pinned_eval_signer_supports_no_score(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch, pin=False)
    an_eval(tmp_path / "ev", RUN_A)
    code, text = _export(capsys, "eee", "--eval", "ev", "--json")
    assert code == 1 and json.loads(text)["reason"] == "export.unsupported-score"


@pytest.mark.parametrize("fmt", FORMATS)
def test_verify_refuses_missing_links_and_edited_scores(tmp_path, monkeypatch, capsys, fmt):
    """Missing-link adversary: a stripped link, a link to another eval, an edited score."""
    world(tmp_path, monkeypatch)
    an_eval(tmp_path / "ev", RUN_A, passing=lambda i: i != 2)
    an_eval(tmp_path / "other", RUN_A, n=3)
    _code, out = _export(capsys, fmt, "--eval", "ev")
    doc = json.loads(out)

    def check(edit) -> str:
        bad = json.loads(json.dumps(doc))
        edit(_rows(fmt, bad)[0])
        (tmp_path / "bad.json").write_bytes(json.dumps(bad, indent=2, sort_keys=True).encode())
        code, text = _export(capsys, fmt, "--eval", "ev", "--verify", "bad.json", "--json")
        assert code != 0
        return json.loads(text)["reason"]

    assert check(lambda r: r.pop("verifiable_bundle")) == "export.missing-link"
    assert check(lambda r: r["verifiable_bundle"].update(digest="sha256:" + "0" * 64)) == (
        "export.missing-link"
    )
    if fmt == "hf-eval-results":
        assert check(lambda r: r.update(value=1.0)) == "export.mismatch"
    else:
        assert check(lambda r: r["score_details"].update(score=1.0)) == "export.mismatch"
    (tmp_path / "good.json").write_bytes(out.encode("utf-8"))
    code, text = _export(capsys, fmt, "--eval", "other", "--verify", "good.json", "--json")
    assert code != 0 and json.loads(text)["reason"] == "export.missing-link"


def test_export_spelling_and_two_evals(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    an_eval(tmp_path / "ev", RUN_A)
    an_eval(tmp_path / "ev2", RUN_A, n=2)
    code, out, _err = tine(
        capsys, "export", "eee", "--model", "m", "--eval", "ev", "--eval", "ev2", "--repo", "r"
    )
    assert code == 0, out
    rows = json.loads(out)["evaluation_results"]
    assert len(rows) == 2 and rows == sorted(rows, key=lambda r: r["evaluation_name"])
    code, out, _err = tine(
        capsys,
        "exports",
        "eee",
        "--model",
        "m",
        "--eval",
        "ev",
        "--eval",
        "ev",
        "--repo",
        "r",
        "--json",
    )
    assert code == 1 and json.loads(out)["reason"] == "export.unsupported-score"
