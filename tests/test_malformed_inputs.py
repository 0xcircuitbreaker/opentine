"""A malformed file is refused with a sentence about the file, whichever command reads it."""

from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from opentine import (
    _contrib_denylist,
    _eval_coverage,
    _json_shallow,
    _review_rules,
    _sft_verify,
    _signing_verify,
)
from opentine._eval_dataset import DatasetError
from opentine._signed_record import RecordError
from opentine.monitors import backtest
from tests.test_cli_e2e_local import repo, tine_json  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")
DEEP = "[" * 5000
READS_JSON = [
    "alert test --event bad",
    "dataset canary-check bad",
    "trust witness doctor --log-vkey v --key-file k.key --name n --registry bad",
    "verify run.tine --policy bad",
    "dataset canary-sign --run heads/r3 --key-file k.key bad",
    "fork run.tine --from-step 1 --edit-file bad",
    "safety integrity region-pin --key-file k.key --regions bad",
    "redact verify bad",
    "safety compliance check --profile bad run.tine",
    "study uplift suite bad",
]


@pytest.mark.parametrize("command", READS_JSON)
def test_deep_json_is_refused_before_it_is_parsed(command, repo, capsys, monkeypatch):  # noqa: F811
    Path("bad").write_text(DEEP)
    repo.load_run("heads/r3").save("run.tine")
    monkeypatch.setattr(_json_shallow.json, "loads", _refuse_deep(_json_shallow.json.loads))
    document = tine_json(capsys, *command.split(), code=None)
    assert document.get("error", {}).get("code") != "not_found", document


def _refuse_deep(real):
    def loads(text, *args, **kwargs):
        body = text if isinstance(text, str) else bytes(text).decode("utf-8", "replace")
        assert "[" * 300 not in body, "the decoder saw it"
        return real(text, *args, **kwargs)

    return loads


def test_a_file_is_read_in_any_encoding_json_allows():
    for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-32-le"):
        assert _json_shallow.loads_file('{"a": "é"}'.encode(encoding)) == {"a": "é"}
    with pytest.raises(ValueError, match="nested deeper"):
        _json_shallow.loads_file(DEEP.encode())


@pytest.mark.parametrize(
    "line", ['{"output": "x"}', "[1]", '{"id": "c0", "output": "x", "epoch": []}']
)
def test_an_outputs_line_without_an_id_is_named(line, repo, capsys):  # noqa: F811
    Path("d.jsonl").write_text(json.dumps({"id": "c0", "input": "q", "expected": "a"}) + "\n")
    Path("o.jsonl").write_text(line + "\n")
    said = tine_json(capsys, "eval", "run", "d.jsonl", "--scorer", "exact",
                     "--outputs", "o.jsonl", "--run", "heads/r3", "--key-file", "k.key",
                     "--output", "ev", code=None)["error"]["message"]  # fmt: skip
    assert "outputs line" in said or "object" in said, said


def test_a_delegation_chain_that_holds_no_certificates_is_refused(repo, capsys):  # noqa: F811
    Path("chain.json").write_text("[1, null]")
    said = tine_json(capsys, "key", "delegation", "show", "chain.json", code=None)
    assert "a certificate is an object" in json.dumps(said)


def test_a_deny_list_is_bounded_before_it_is_compiled(tmp_path, monkeypatch):
    path = tmp_path / "terms"
    path.write_text("a" * (_contrib_denylist.MAX_TERM + 1))
    never = SimpleNamespace(escape=re.escape, compile=lambda *_: pytest.fail("compiled"))
    monkeypatch.setattr(_contrib_denylist, "re", never)
    with pytest.raises(_contrib_denylist.DenyListError, match="longer than"):
        _contrib_denylist.load(path)
    monkeypatch.setattr(_contrib_denylist, "MAX_LIST_BYTES", 100)
    with pytest.raises(_contrib_denylist.DenyListError, match="larger than"):
        _contrib_denylist.load(path)


@pytest.mark.parametrize("command", ["object", "context"])
def test_an_object_that_is_not_there_is_not_found(command, repo, capsys):  # noqa: F811
    missing = "event:sha256:" + "a" * 64
    error = tine_json(capsys, "repo", command, missing, code=3)["error"]
    assert error["code"] == "not_found" and error["message"].endswith(f"no such object: {missing}")


def test_an_empty_file_name_is_not_a_missing_option(repo, capsys):  # noqa: F811
    argv = ("prompt", "push", "p1", "--file=", "--key-file", "k.key")
    assert "NoneType" not in tine_json(capsys, *argv, code=None)["error"]["message"]


@pytest.mark.parametrize("name", ["scheme", "alg", "value", "public_key", "signer"])
@pytest.mark.parametrize("value", [{}, [], [{}], 1.5, True])
def test_a_signature_field_of_another_type_does_not_verify(name, value):
    block = {"scheme": "tine-sig/3", "alg": "ed25519", "value": "00", "public_key": "00"}
    found = _signing_verify.verify_block({**block, name: value}, lambda _: b"",
                                         schemes=("tine-sig/3",), trust_embedded=True)  # fmt: skip
    assert not found.ok


def test_a_run_name_or_a_trajectory_step_of_another_type_is_refused(tmp_path):
    given = {"c0": {"id": "c0", "output": "x", "run": ["r"]}}
    with pytest.raises(DatasetError, match="run of item"):
        _eval_coverage.expand([{"id": "c0", "input": "q"}], given, 1, None, False)
    path = tmp_path / "t.jsonl"
    path.write_text('{"steps": [[]]}\n')
    with pytest.raises(ValueError, match="steps list"):
        backtest.read_trajectories([str(path)])


def test_sft_manifest_rows_of_another_type_are_findings():
    claim = {"convention": _sft_verify.CONVENTION, "proof": {}, "lines": 1, "sft_sha256": ""}
    for rows in ("text", ["text"], [{"run": []}]):
        report = _sft_verify.verify({"claim": {**claim, "kept": rows, "excluded": []}}, b"")
        assert not report["ok"] and "sft.manifest" in json.dumps(report["findings"])


def test_a_review_subject_whose_repository_is_not_text_is_malformed():
    subject = dict.fromkeys(_review_rules.SUBJECT_FIELDS, {})
    with pytest.raises(RecordError):
        _review_rules._subjects({"subjects": [subject], "findings": []}, {"a"})
