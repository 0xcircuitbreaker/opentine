"""0.92 review: laundering and probe-timing holes found in red-team review."""

from __future__ import annotations

import json

import pytest

from opentine import _data_lineage as dl
from opentine._data_fingerprint import describe
from opentine._data_status import status
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import key
from tests.test_092_data_lineage import AT, SEEDS, _items, _world

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def test_a_dataset_taint_by_file_follows_an_unrecorded_reencoding(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    bad = _items(20, "leak")
    tainted = describe(bad)  # never imported or derived: only the taint names it
    dl.taint(repo, {"kind": "dataset", "digest": tainted["digest"]}, "benchmark leak",
             key(SEEDS["curator"]), AT, described=tainted)  # fmt: skip
    laundered = describe([{"prompt": i["input"], "answer": i["expected"]} for i in bad[:5]])
    assert laundered["digest"] != tainted["digest"]
    assert status(repo, laundered)["tainted"]
    assert not status(repo, describe(_items(5, "clean")))["tainted"]


def test_a_taint_fingerprint_list_must_match_its_digest(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    real = describe(_items(5, "leak"))
    other = describe(_items(5, "clean"))
    with pytest.raises(ValueError):
        dl.taint(repo, {"kind": "dataset", "digest": real["digest"]}, "x",
                 key(SEEDS["curator"]), AT, described=other)  # fmt: skip
    assert json.dumps(real["fingerprints"])


def test_an_eval_run_after_the_reveal_with_a_backdated_time_is_not_clean(tmp_path, monkeypatch):
    from opentine import _probe_report, _probe_set
    from tests import test_092_probes as tp

    repo = tp._world(tmp_path, monkeypatch)
    visible = tp._visible()
    auditor = key(tp.SEEDS["auditor"])
    made = _probe_set.commit(repo, visible, "0.1", auditor, tp.T_COMMIT, seed=tp.SEED)
    mixed = made["set"]["scorer"]
    probes = {mixed[p]["id"] for p in _probe_set.probe_positions(tp.SEED, 40, 4)}
    truth = tp._honest(visible)
    weak = next(i["id"] for i in mixed if i["id"] not in probes)  # the honest run misses one
    honest = tp._eval(tmp_path, mixed, lambda i: "?" if i["id"] == weak else truth(i), "honest")
    _probe_set.reveal(repo, made["secret"], auditor, tp.T_REVEAL, evals=[honest])
    assert _probe_report.evaluate(repo, honest)["findings"] == []
    # after the reveal the loop knows the probes: it games every other item, fails the
    # probes on purpose and claims the eval ran before the reveal
    late = tp._eval(tmp_path, mixed, lambda i: truth(i) if i["id"] in probes else i["expected"],
                    "late")  # fmt: skip
    codes = [f["code"] for f in _probe_report.evaluate(repo, late)["findings"]]
    assert codes == ["probe.reveal-early"]
    refused, _ = _probe_report.findings({"profile": "rsi"}, repo.path, late)
    assert [r["code"] for r in refused] == ["promote.probe-reveal-early"]


def test_a_reveal_refuses_an_eval_of_another_dataset(tmp_path, monkeypatch):
    from opentine import _probe_set
    from tests import test_092_probes as tp

    repo = tp._world(tmp_path, monkeypatch)
    visible = tp._visible()
    auditor = key(tp.SEEDS["auditor"])
    made = _probe_set.commit(repo, visible, "0.1", auditor, tp.T_COMMIT, seed=tp.SEED)
    other = tp._eval(tmp_path, visible, tp._honest(visible), "other")
    with pytest.raises(_probe_set.ProbeError):
        _probe_set.reveal(repo, made["secret"], auditor, tp.T_REVEAL, evals=[other])


def test_under_rsi_an_eval_that_does_not_verify_is_not_waved_through(tmp_path, monkeypatch):
    from opentine import _probe_report
    from tests import test_092_probes as tp

    repo = tp._world(tmp_path, monkeypatch)
    visible = tp._visible()
    ev = tp._eval(tmp_path, visible, tp._honest(visible), "ev")
    from opentine._eval_run import VERDICTS

    body = (ev / VERDICTS).read_bytes()
    assert b'"passed": true' in body
    (ev / VERDICTS).write_bytes(body.replace(b'"passed": true', b'"passed": false', 1))
    refused, _ = _probe_report.findings({"profile": "rsi"}, repo.path, ev)
    assert [r["code"] for r in refused] == ["promote.probe-invalid"]
    refused, advised = _probe_report.findings({}, repo.path, ev)
    assert refused == [] and [a["code"] for a in advised] == ["advisory:promote.probe-invalid"]
