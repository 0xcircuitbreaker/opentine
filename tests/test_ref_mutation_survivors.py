"""Ref-mutation edge cases that earlier tests let survive (T2, T3, T8)."""

from __future__ import annotations

import pytest

from opentine._ref_delete import delete_ref
from opentine.kernel import KernelError
from opentine.repository import Repo
from opentine.repository._packed_refs import HEADER, encode_packed, parse_packed
from opentine.repository._ref_retry import RefCasMismatch
from opentine.repository._ref_txn import update_refs
from opentine.repository._reflog import read_reflog
from opentine.trace import Recorder


def _two_runs(tmp_path):
    repo = Repo.init(tmp_path / "repo")
    runs = [Recorder.start(repo, ref=None, prompt=p, capture=False).run_id for p in "12"]
    return repo, *runs


def test_a_transaction_naming_one_ref_twice_is_refused_before_any_write(tmp_path):
    repo, first, second = _two_runs(tmp_path)
    updates = [("heads/x", first, None), ("heads/x", second, None)]

    with pytest.raises(ValueError, match="distinct refs"):
        update_refs(repo.path, updates, "local")

    assert repo.read_ref("heads/x") is None
    assert read_reflog(repo.path, "heads/x") == []


@pytest.mark.parametrize("stale", ["other", None])
def test_delete_refuses_a_stale_or_absent_expected_oid(tmp_path, stale):
    repo, first, second = _two_runs(tmp_path)
    repo.update_ref("heads/x", first, expected_old=None)
    expected = second if stale == "other" else None

    with pytest.raises(RefCasMismatch):
        delete_ref(repo.path, "heads/x", expected)

    assert repo.read_ref("heads/x") == first
    delete_ref(repo.path, "heads/x", first)
    assert repo.read_ref("heads/x") is None


def test_packed_refs_reject_duplicate_and_unsorted_lines(tmp_path):
    _, first, second = _two_runs(tmp_path)
    good = encode_packed({"heads/a": first, "heads/b": second})
    assert parse_packed(good) == {"heads/a": first, "heads/b": second}
    lines = good[len(HEADER) :].splitlines(keepends=True)
    for body in (lines[0] + lines[0], lines[1] + lines[0]):
        with pytest.raises(KernelError, match="unsorted or duplicate"):
            parse_packed(HEADER + body)
