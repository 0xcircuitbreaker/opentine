"""Ref components up to the 240-byte limit stay writable (0.99.13, SEC-4).

The guard lock's private stamp name used to be "<ref>.lock.new-<pid>-<tid>-<n>..lock",
about 40 bytes longer than the ref, so a legal component over ~215 bytes failed
with a raw ``OSError: [Errno 36]``. Lock stamps now use a fixed-length name, and
ENAMETOOLONG from a filesystem with a shorter limit is a coded refusal.
"""

from __future__ import annotations

import errno
import json

import pytest

from opentine import Run, StepKind, cli
from opentine._ref_delete import delete_ref
from opentine.repository import Repo, _ref_txn
from opentine.repository._refs import MAX_REF_COMPONENT_BYTES, RefNameTooLong


@pytest.fixture
def repo(tmp_path, monkeypatch):
    found = Repo.init(tmp_path / "r")
    run = Run(id="r1", model_info="mock-model", user_prompt="p")
    run.add_step(StepKind.think, {"text": "t"}, {"a": 1})
    found.put_run(run, ref="heads/main")
    monkeypatch.chdir(tmp_path / "r")
    return found


def _tine(capsys, *argv: str) -> tuple[int, dict]:
    capsys.readouterr()
    try:
        cli.main([*argv, "--json"])
        code = 0
    except SystemExit as exc:
        code = exc.code or 0
    out = capsys.readouterr().out.strip()
    return code, json.loads(out.splitlines()[-1]) if code else {}


@pytest.mark.parametrize("length", [199, 200, 201, 240])
def test_a_branch_at_the_boundary_is_written_moved_and_deleted(repo, capsys, length):
    assert MAX_REF_COMPONENT_BYTES == 240
    ref = "heads/" + "b" * length
    main = repo.read_ref("heads/main")
    code, _ = _tine(capsys, "branch", "b" * length)
    assert code == 0 and repo.read_ref(ref) == main
    repo.update_ref(ref, main, expected_old=main)  # the single-ref CAS path
    repo.update_refs([("heads/" + "c" * length, main, None)])  # the transaction path
    assert repo.read_ref("heads/" + "c" * length) == main
    delete_ref(repo.path, ref, main)
    assert repo.read_ref(ref) is None
    assert not [p.name for p in (repo.path / "refs" / "heads").iterdir() if "lock" in p.name]


def test_one_byte_over_the_limit_is_an_invalid_ref_name(repo, capsys):
    code, body = _tine(capsys, "branch", "b" * 241)
    assert code == 2 and body["error"]["code"] == "usage" and body["error"]["reason"] == "ref"


def _too_long(*_args, **_kwargs):
    raise OSError(errno.ENAMETOOLONG, "File name too long")


def test_enametoolong_on_a_ref_write_is_a_coded_refusal(repo, capsys, monkeypatch):
    monkeypatch.setattr(_ref_txn, "locked_after_recovery", _too_long)
    code, body = _tine(capsys, "branch", "short")
    assert code == 1
    assert body["error"]["code"] == "refused"
    assert body["error"]["reason"] == "ref-name-too-long"


def test_enametoolong_is_typed_on_every_ref_writer(repo, monkeypatch):
    main = repo.read_ref("heads/main")
    monkeypatch.setattr(_ref_txn, "locked_after_recovery", _too_long)
    with pytest.raises(RefNameTooLong):
        repo.update_ref("heads/x", main)
    with pytest.raises(RefNameTooLong):
        delete_ref(repo.path, "heads/main", main)
    monkeypatch.undo()
    monkeypatch.setattr(_ref_txn, "retry_contended", _too_long)
    with pytest.raises(RefNameTooLong):
        repo.update_refs([("heads/y", main, None)])


def test_other_os_errors_are_not_relabelled(repo, monkeypatch):
    def denied(*_args, **_kwargs):
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(_ref_txn, "locked_after_recovery", denied)
    with pytest.raises(PermissionError):
        repo.update_ref("heads/x", repo.read_ref("heads/main"))
