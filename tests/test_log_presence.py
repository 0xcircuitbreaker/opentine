"""A pinned log key checks a log; a log that is not there does not pass."""

from __future__ import annotations

import json
import shutil

import pytest

from opentine import _custody, cli
from opentine.repository import Repo, _oplog
from opentine.repository._tlog import LogError
from opentine.repository._tlog_note import stored_vkey, verify_log, vkey_for


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return Repo.init(".")


def _tine(capsys, *argv):
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = exc.code
    return code, *capsys.readouterr()


def _move(repo, name="heads/a"):
    with _oplog.operation("tine test"):
        repo.update_ref(name, repo.put("run", {"events": [], "roots": [], "tips": []}))


def test_a_missing_log_fails_under_a_pinned_key(repo, capsys):
    _move(repo)
    root = _oplog.log_root(repo.path)
    vkey = stored_vkey(root)
    assert _tine(capsys, "repo", "op", "verify", "--vkey", vkey, "--json")[0] == 0
    shutil.rmtree(root)
    for key in (vkey, "garbage"):
        code, out, _err = _tine(capsys, "repo", "op", "verify", "--vkey", key, "--json")
        assert code == 1 and "error" in json.loads(out)
        assert _tine(capsys, "trust", "custody", "verify", "--vkey", key)[0] == 4
    with pytest.raises(LogError):
        verify_log(_custody.log_root(repo.path), _custody.ORIGIN, vkey_for("x", b"\0" * 32))


def test_without_a_pin_an_absent_log_is_named_not_verified(repo, capsys):
    code, out, err = _tine(capsys, "repo", "op", "verify")
    assert code == 0 and "no op log" in out + err and "Verified" not in out + err
    code, out, err = _tine(capsys, "trust", "custody", "verify")
    assert code == 0 and "no custody log" in out + err and "Verified" not in out + err


def test_a_damaged_log_key_is_a_warning_after_the_ref_moved(repo, capsys):
    _move(repo)
    (_oplog.log_root(repo.path) / "key").write_text("not a key\n")
    _move(repo, "heads/b")
    err = capsys.readouterr().err
    assert "heads/b" in repo.list_refs() and "op log not written" in err and "Traceback" not in err
