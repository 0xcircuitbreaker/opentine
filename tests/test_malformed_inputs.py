"""A malformed file is refused with a sentence about the file, whichever command reads it."""

from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from opentine import _contrib_denylist, _json_shallow
from tests.test_cli_e2e_local import repo, tine_json  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")
DEEP = "[" * 5000
READS_JSON = [
    "alert test --event bad",
    "dataset canary-check --canaries bad --lengths bad",
    "dataset canary-sign --run heads/r3 --key-file k.key bad",
    "fork run.tine --from-step 1 --edit-file bad",
    "safety integrity region-pin --key-file k.key --regions bad",
    "schema validate bad",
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
    assert document["error"]["code"] != "not_found", document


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


def test_an_object_that_is_not_there_is_not_found(repo, capsys):  # noqa: F811
    missing = "blob:sha256:" + "a" * 64
    error = tine_json(capsys, "repo", "object", missing, code=3)["error"]
    assert error["code"] == "not_found" and error["message"].endswith(f"no such object: {missing}")


def test_an_empty_file_name_is_not_a_missing_option(repo, capsys):  # noqa: F811
    argv = ("prompt", "push", "p1", "--file=", "--key-file", "k.key")
    assert "NoneType" not in tine_json(capsys, *argv, code=None)["error"]["message"]
