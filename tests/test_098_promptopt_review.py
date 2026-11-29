"""0.98 review: malformed signed checkpoints, out-of-range scores, a duplicate import
through another adapter, and a checkpoint chain signed by an optimizer key."""

from __future__ import annotations

from pathlib import Path

import pytest

from opentine import _containment_records as records
from opentine import _lineage_checkpoint as ckpt
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import key
from tests.test_098_lineage_import import SEEDS, _codes, _do, world  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


@pytest.mark.parametrize("bad", [{"previous": ["x"]}, {"seq": "2"}, {"files": "x"}])
def test_a_malformed_signed_checkpoint_is_a_finding_not_a_crash(world, capsys, bad):  # noqa: F811
    repo, run, _ = world
    _, first = _do(capsys, "checkpoint", "gepa", run)
    claim = dict(repo.get(first["checkpoint"]).payload()["claim"])
    records.record(repo, run, claim | {"seq": 2, "previous": first["checkpoint"]} | bad,
                   key(SEEDS["stranger"]), ckpt.HOLD + run)  # fmt: skip
    code, body = _do(capsys, "resume-check", "gepa", run)
    assert code == 1 and "resume.chain-broken" in _codes(body)
    code, body = _do(capsys, "import", "gepa", run)
    assert code == 1 and "resume.chain-broken" in _codes(body)


@pytest.mark.parametrize("value", ['"1e999999999"', '"-1e-999999999"', '"1' + "0" * 200 + '"'])
def test_a_score_out_of_range_is_refused_not_a_crash(world, capsys, value):  # noqa: F811
    _, run, _ = world
    path = Path("gepa/run_log.json")
    raw = path.read_bytes()
    assert b"0.75," in raw
    path.write_bytes(raw.replace(b"0.75,", value.encode() + b",", 1))
    code, body = _do(capsys, "import", "gepa", run)
    assert code == 1 and "score" in body["error"]["message"]


def test_the_same_state_through_another_adapter_is_still_a_duplicate(world, capsys):  # noqa: F811
    _, run_a, run_b = world
    assert _do(capsys, "import", "gepa", run_a)[0] == 0
    code, body = _do(capsys, "import", "dspy", run_b, "loop", "gepa")
    assert code == 1 and _codes(body) == {"lineage.import-duplicate"}


def test_import_refuses_a_chain_signed_by_an_optimizer_key(world, capsys):  # noqa: F811
    repo, run_a, run_b = world
    _, taken = _do(capsys, "checkpoint", "gepa", run_b)
    claim = dict(repo.get(taken["checkpoint"]).payload()["claim"]) | {"run": run_a}
    records.record(repo, run_a, claim, key(SEEDS["optimizer"]), ckpt.HOLD + run_a)
    code, body = _do(capsys, "import", "gepa", run_a)
    assert code == 1 and "resume.optimizer-signer" in _codes(body)
