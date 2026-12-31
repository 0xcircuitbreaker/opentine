"""A stored JSON file that is not an object is a ValueError, not a crash further on."""

from __future__ import annotations

import json

import pytest

from opentine._json_object import load_object
from opentine.promotion import read_state


def test_only_an_object_loads():
    assert load_object(b'{"a": 1}', "x") == {"a": 1}
    for raw in ("[]", "null", '"a"', "3"):
        with pytest.raises(ValueError, match="the file is not a JSON object"):
            load_object(raw, "the file")
    with pytest.raises(json.JSONDecodeError):
        load_object("{", "the file")


def test_a_label_state_that_is_a_list_is_refused_by_name(tmp_path):
    (tmp_path / "prod.json").write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="the state of label 'prod' is not a JSON object"):
        read_state(tmp_path, "prod")


@pytest.mark.parametrize("module", ["_project_ref", "_registry_refs", "_registry_sync"])
def test_a_record_blob_that_is_a_list_is_refused(tmp_path, module):
    import importlib

    from opentine import Repo

    repo = Repo.init(tmp_path / "repo")
    oid = repo.put("blob", b"[1]", redact=False)
    load = importlib.import_module(f"opentine.repository.{module}")._load
    with pytest.raises(ValueError, match="is not a JSON object"):
        load(repo, oid)


@pytest.mark.parametrize("kind", [str, bytes])
def test_a_deeply_nested_value_is_refused_before_it_is_parsed(kind):
    raw = '{"a": ' + "[" * 5000 + "]" * 5000 + "}"
    with pytest.raises(ValueError, match="nested deeper"):
        load_object(raw if kind is str else raw.encode(), "the file")


def test_a_deeply_nested_label_state_is_refused(tmp_path):
    (tmp_path / "prod.json").write_text('{"history": ' + "[" * 5000 + "]" * 5000 + "}", "utf-8")
    with pytest.raises(ValueError, match="nested deeper"):
        read_state(tmp_path, "prod")
