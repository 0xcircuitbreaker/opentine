"""A malformed file is refused in words, not with the text of a Python error."""

from __future__ import annotations

import json
import re
import sys

import pytest

from opentine import _probe_monitor, _sft_verify, cli
from opentine.monitors import rule
from opentine.repository import Repo

INTERNAL = re.compile(r"NoneType|Namespace|recursion|has no attribute|not iterable|not supported")
DEEP = "[" * 100_000


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Repo.init(".")
    (tmp_path / "null.json").write_text("null")
    (tmp_path / "deep.json").write_text(DEEP)
    (tmp_path / "rows.jsonl").write_text('{"id":"a"}\n')
    return tmp_path


CASES = [
    ("agent", "scaffold-diff", "null.json", "null.json"),
    ("share", "bundle"),
    ("dataset", "show", "deep.json"),
    ("dataset", "export", "deep.json"),
    ("dataset", "audit", "--key-file=", "rows.jsonl"),
    ("merge-history", "apply", "deep.json"),
    ("review", "import", "deep.json"),
]


@pytest.mark.parametrize("argv", CASES, ids=" ".join)
def test_a_command_says_what_is_wrong(folder, capsys, argv):
    with pytest.raises(SystemExit) as err:
        cli.main(list(argv))
    text = "".join(capsys.readouterr()) + (
        err.value.code if isinstance(err.value.code, str) else ""
    )
    assert err.value.code not in (0, None)
    assert text.strip() and not INTERNAL.search(text), text


@pytest.mark.parametrize("field", ["rules", "actions"])
def test_a_monitor_spec_with_a_list_that_is_none(field):
    spec = {"kind": "rule", "monitor": "m", "actions": [{"at": 1, "action": "block"}], field: None}
    with pytest.raises(ValueError, match=field):
        rule.parse(spec)


def test_a_step_that_is_not_an_object():
    with pytest.raises(ValueError, match="a step is an object"):
        rule.seen(None)


def test_an_integer_no_float_holds_is_not_a_number():
    assert not _probe_monitor._num(10**400)
    assert _probe_monitor._num(int(sys.float_info.max)) and _probe_monitor._num(1.5)


def test_sft_rows_with_metadata_that_is_not_an_object():
    assert _sft_verify._parse(json.dumps({"messages": [], "metadata": [1]}).encode()) is None
