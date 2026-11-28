"""0.92 re-review: holes a loop holding only its optimizer key could use.

Data: a digest-only taint laundered through a recorded subset and an
unrecorded re-encoding. Probes: a second reveal binding an eval run after the
seed was public, and a revealed seed reused for a new commitment. Selection: a
record whose selector artifact is not the variant's selector slot, and a
backdated record reordering the rule-changed advisory.
"""

from __future__ import annotations

import pytest

from opentine import _containment_records as records
from opentine import _data_lineage as dl
from opentine import _probe_report, _probe_set
from opentine._data_fingerprint import describe
from opentine._data_status import status
from opentine.repository._holds import DATASET_RECORD
from tests import test_092_probes as tp
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import AT, RUN_B, key
from tests.test_086_promote_plan import Room
from tests.test_092_data_lineage import SEEDS, _items, _world
from tests.test_092_selection import _promote, _rsi_roles
from tests.test_092_selection import _tine as tine

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
DAY = "2027-02-01T10:00:00Z"


@pytest.fixture
def room(tmp_path):
    return Room(tmp_path)


def test_a_digest_taint_survives_a_recorded_subset_then_an_unrecorded_copy(
        tmp_path, monkeypatch):  # fmt: skip
    repo = _world(tmp_path, monkeypatch)
    curator = key(SEEDS["curator"])
    bad, clean = _items(20, "leak"), _items(20, "clean")
    leak = describe(bad)  # tainted by digest only: no fingerprints known for it
    dl.taint(repo, {"kind": "dataset", "digest": leak["digest"]}, "leak", curator, DAY)
    sub = describe(bad[:8])
    dl.derive(repo, "subset", sub, curator, DAY, inputs=[leak["digest"]])
    assert status(repo, sub)["tainted"]
    copy = describe([{"prompt": i["input"], "answer": i["expected"]} for i in bad[:8]])
    assert status(repo, copy)["tainted"]
    # a mix keeps clean items clean when the clean input's items are known
    base = describe(clean)
    dl.derive(repo, "import", base, curator, DAY, source="https://example.org/clean")
    mix = describe(clean + bad[:3])
    dl.derive(repo, "mix", mix, curator, DAY, inputs=[base["digest"], leak["digest"]])
    assert status(repo, mix)["tainted"]
    assert not status(repo, describe(clean[:10]))["tainted"]
    assert status(repo, describe([{"q": i["input"]} for i in bad[:3]]))["tainted"]


def _probe_world(tmp_path, monkeypatch):
    repo = tp._world(tmp_path, monkeypatch)
    visible, auditor = tp._visible(), key(tp.SEEDS["auditor"])
    made = _probe_set.commit(repo, visible, "0.1", auditor, tp.T_COMMIT, seed=tp.SEED)
    honest = tp._eval(tmp_path, made["set"]["scorer"], tp._honest(visible), "honest")
    _probe_set.reveal(repo, made["secret"], auditor, tp.T_REVEAL, evals=[honest])
    return repo, visible, auditor, made, honest


def test_a_commitment_is_revealed_once(tmp_path, monkeypatch):
    repo, _visible, auditor, made, honest = _probe_world(tmp_path, monkeypatch)
    late = tp._eval(tmp_path, made["set"]["scorer"], lambda i: i["expected"], "late")
    with pytest.raises(_probe_set.ProbeError, match="already revealed"):
        _probe_set.reveal(repo, made["secret"], auditor, "2027-03-02T11:00:00Z", evals=[late])
    # a second reveal written past the check does not bind the late eval
    first = records.scan(repo, (_probe_set.REVEAL,))[0]["claim"]
    index = _probe_set._log(
        repo, _probe_set.reveal_note(made["record"], [_probe_set.eval_digest(late)])
    )
    body = {**first, "evals": [_probe_set.eval_digest(late)], "log": {"index": index},
            "at": "2027-03-02T11:00:00Z"}  # fmt: skip
    target = records.read(repo, made["record"])["target"]
    records.record(repo, target, body, auditor, f"{DATASET_RECORD}probe:reveal:x")
    assert _probe_report.evaluate(repo, late)["findings"] != []
    assert _probe_report.evaluate(repo, honest)["findings"] == []


def test_a_revealed_seed_is_not_reused(tmp_path, monkeypatch):
    repo, visible, auditor, _made, _honest = _probe_world(tmp_path, monkeypatch)
    other = [{**v, "input": v["input"] + " (v2)"} for v in visible]
    with pytest.raises(_probe_set.ProbeError, match="seed"):
        _probe_set.commit(repo, other, "0.2", auditor, tp.T_COMMIT, seed=tp.SEED)


def _selected_variant(room, selector: str | None) -> str:
    from opentine._lineage import record

    arts = {"code_tree": "sha256:" + "2" * 64, **({"selector": selector} if selector else {})}
    from tests.promote_helpers import PROMOTER

    return record(key(PROMOTER), run=RUN_B, store=room.repo / ".tine" / "lineage",
                  parents=["sha256:" + "9" * 64], at=AT, artifacts=arts)["variant"]  # fmt: skip


def _select(room, variant: str, selector: str | None) -> None:
    from pathlib import Path

    from opentine._lineage_selection import record
    from tests.selection_helpers import SELECTION_RUN, SELECTOR

    rows = [{"variant": variant, "verdict": "accepted", "stage": None, "reason": "best"}]
    record(key(SELECTOR), run=SELECTION_RUN, body={"candidates": rows, "stages": []},
           store=Path(room.repo / ".tine" / "lineage"), plan_sha256=room.plan_sha,
           selector_artifact=selector, at=AT)  # fmt: skip


@pytest.mark.parametrize("profile", ["rsi", None])
def test_a_selection_by_another_selector_artifact_than_the_variants(room, capsys, profile):
    from tests.plan_helpers import plan_sha, write_plan

    _rsi_roles(room)
    plan, reveal = write_plan(room.base, room.rows, max_candidates=2)
    room.plan_sha = plan_sha(plan)
    variant = _selected_variant(room, "sha256:" + "a" * 64)
    _select(room, variant, "sha256:" + "b" * 64)
    pol = {"profile": "rsi"} if profile else {}
    code, row = _promote(room, capsys, plan, reveal, **pol)
    codes = {r["code"] for r in row.get("refusals") or []}
    advised = {a["code"] for a in row.get("advisories") or []}
    if profile:
        assert code == 1 and "promote.selection-selector-mismatch" in codes
        assert "promote.selection-missing" in codes
    else:
        assert "advisory:promote.selection-selector-mismatch" in advised
    _select(room, variant, "sha256:" + "a" * 64)
    code, row = _promote(room, capsys, plan, reveal, **pol)
    if profile:  # the mismatched record still stands, and still refuses
        assert code == 1 and "promote.selection-missing" not in _codes_of(row)


def _codes_of(row: dict) -> set[str]:
    return {r["code"] for r in row.get("refusals") or []}


def test_a_backdated_selection_does_not_reorder_the_rule_change(room, capsys):
    from tests.selection_helpers import SELECTOR, write_body

    selector = room.base / "selector.key"
    selector.write_text(SELECTOR, encoding="utf-8")
    stages = [{"name": "s1", "metric": "pass_rate", "comparator": ">=", "threshold": "0.5"}]
    rows = [{"variant": "sha256:" + "1" * 64, "verdict": "accepted", "stage": None,
             "reason": "best"}]  # fmt: skip
    common = ["lineage", "select", "--repo", room.repo.as_posix(), "--run", RUN_B, "--key",
              selector.as_posix(), "--loop", "evo", "--json"]  # fmt: skip
    first = write_body(room.base / "g1.json", {"candidates": rows, "stages": stages})
    code, one = tine(capsys, *common, "--candidates", first.as_posix(), "--at", AT)
    assert code == 0
    lowered = [{**stages[0], "threshold": "0.2"}]
    second = write_body(room.base / "g2.json", {"candidates": rows, "stages": lowered})
    code, two = tine(
        capsys, *common, "--candidates", second.as_posix(), "--at", "2001-01-01T00:00:00Z"
    )  # backdated before the first
    assert code == 0 and len(two["advisories"]) == 1
    detail = two["advisories"][0]["detail"]
    assert f"from selection {one['selection'][:12]} to {two['selection'][:12]}" in detail
    assert detail.index("'0.5'") < detail.index("'0.2'")
