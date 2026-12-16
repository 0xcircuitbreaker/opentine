"""C5: a corrupt oversight decision fails closed (promotion and curation)."""

from __future__ import annotations

import pytest

from opentine import _dataset_taint, _oversight
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.test_oversight_gate import RUN, _approve, _codes, repo  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def _corrupt(store, oid: str) -> None:
    kind, digest = oid.split(":")[0], oid.rsplit(":", 1)[1]
    path = store.path / "objects" / kind / digest[:2] / digest[2:]
    path.chmod(0o644)
    path.write_bytes(b"\x00not an object")


def test_a_corrupt_rejection_blocks_promotion(repo):  # noqa: F811
    _approve(repo, "a2")
    _approve(repo, "a3")
    reject = _approve(repo, "a1", decision="reject")
    assert _codes(repo) == ["promote.oversight-rejected"]
    _corrupt(repo, reject)
    assert _codes(repo) == ["promote.oversight-corrupt"]


def test_a_corrupt_decision_is_reported_not_dropped(repo):  # noqa: F811
    oid = _approve(repo, "a1", decision="reject")
    _corrupt(repo, oid)
    assert _oversight.corrupt_ids(repo) == [oid]
    with pytest.raises(_oversight.CorruptDecision):
        _oversight.load(repo, oid)


def test_a_corrupt_held_decision_stops_curation(repo):  # noqa: F811
    oid = _approve(repo, "a1", decision="reject", candidate=RUN)
    assert RUN in _dataset_taint.tainted(repo)
    _corrupt(repo, oid)
    with pytest.raises(_dataset_taint.TaintFilterError, match="oversight decision"):
        _dataset_taint.tainted(repo)
