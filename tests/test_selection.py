"""0.92: selection records feed the candidate count of ``tine promote --plan``.

A loop hides its rejects or spreads its candidates across invented parent
sets so that each looks like the only child of its parents. The selection
records under the plan still name every candidate considered, so the count
``m`` (and the corrected alpha) covers them all, and a refusal names the
undercount.
"""

from __future__ import annotations

import json

import pytest

from opentine._lineage import record
from opentine._lineage_selection import SelectionError
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.plan_helpers import plan_sha, write_plan
from tests.promote_helpers import AT, EVALER, PROMOTER, RUN_B, fingerprint, key
from tests.selection_helpers import SELECTOR, accept, selector_role, write_body
from tests.test_promote_plan import Room, _codes, _plan_args, _tine

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")


@pytest.fixture
def room(tmp_path):
    return Room(tmp_path)


def _variants(lineage, n: int, *, fake_parents: bool) -> list[str]:
    """RUN_B's variant first, then *n - 1* others; each under its own invented
    parent set when *fake_parents*, else all under one parent."""
    out = []
    for i in range(n):
        parent = "sha256:" + (f"{i + 1:x}" * 64 if fake_parents else "9" * 64)
        run = RUN_B if i == 0 else "run:sha256:" + f"{i + 48:02x}" * 32
        out.append(
            record(
                key(PROMOTER),
                run=run,
                store=lineage,
                parents=[parent],
                at=AT,
                artifacts={"code_tree": "sha256:" + f"{i + 20:x}" * 32},
            )["variant"]
        )
    return out


def _promote(room, capsys, plan, reveal, **pol):
    return room.promote(capsys, *room.pair(plan=plan), *_plan_args(plan, reveal), **pol)


def _plan_row(room) -> dict:
    return json.loads((room.base / "out" / "decision.json").read_bytes())["claim"]["plan"]


def test_fake_parent_sets_do_not_hide_candidates(room, capsys):
    plan, reveal = write_plan(room.base, room.rows, max_candidates=2)
    lineage = room.repo / ".tine" / "lineage"
    found = _variants(lineage, 3, fake_parents=True)  # each looks like an only child
    code, row = _promote(room, capsys, plan, reveal)
    assert code == 0, row.get("refusals")  # without selection records: 1 sibling each
    assert _plan_row(room)["lineage_candidates"] == 1
    accept(lineage, plan_sha(plan), found[:1], found[1:])
    code, row = _promote(room, capsys, plan, reveal)
    assert code == 1 and "promote.candidates-over-plan" in _codes(row)


def test_hidden_rejects_count_toward_m(room, capsys):
    plan, reveal = write_plan(room.base, room.rows, max_candidates=4)
    lineage = room.repo / ".tine" / "lineage"
    found = _variants(lineage, 1, fake_parents=False)  # only the winner has a record
    hidden = ["sha256:" + f"{i:x}" * 64 for i in (10, 11, 12)]  # rejects never recorded
    accept(lineage, plan_sha(plan), found, hidden)
    code, row = _promote(room, capsys, plan, reveal)
    assert code == 0, row.get("refusals")
    signed = _plan_row(room)
    assert signed["lineage_candidates"] == 1 and signed["selection_candidates"] == 4
    assert signed["candidates"] == 4 and signed["corrected_alpha"] == "0.0125"


def test_a_rejects_segment_is_counted(room, capsys):
    plan, reveal = write_plan(room.base, room.rows, max_candidates=10)
    lineage = room.repo / ".tine" / "lineage"
    found = _variants(lineage, 1, fake_parents=False)
    accept(lineage, plan_sha(plan), found, segment={"root": "ab" * 32, "count": 20})
    code, row = _promote(room, capsys, plan, reveal)
    assert code == 1 and "promote.candidates-over-plan" in _codes(row)
    assert any("21 candidates" in r["detail"] for r in row["refusals"])


def test_a_rejected_candidate_is_refused(room, capsys):
    plan, reveal = write_plan(room.base, room.rows, max_candidates=3)
    lineage = room.repo / ".tine" / "lineage"
    found = _variants(lineage, 2, fake_parents=False)
    accept(lineage, plan_sha(plan), found[1:], found[:1])
    code, row = _promote(room, capsys, plan, reveal)
    assert code == 1 and "promote.selection-rejected" in _codes(row)


def test_records_under_another_plan_do_not_count(room, capsys):
    plan, reveal = write_plan(room.base, room.rows, max_candidates=2)
    lineage = room.repo / ".tine" / "lineage"
    found = _variants(lineage, 1, fake_parents=False)
    accept(lineage, "0" * 64, found, ["sha256:" + "a" * 64, "sha256:" + "b" * 64])
    code, row = _promote(room, capsys, plan, reveal)
    assert code == 0, row.get("refusals")
    assert _plan_row(room)["selection_candidates"] is None


def test_a_tampered_selection_record_counts_as_absent(room, capsys):
    plan, reveal = write_plan(room.base, room.rows, max_candidates=1)
    lineage = room.repo / ".tine" / "lineage"
    found = _variants(lineage, 1, fake_parents=False)
    row = accept(lineage, plan_sha(plan), found)
    path = lineage / "selections" / f"{row['selection']}.json"
    path.write_bytes(path.read_bytes().replace(b'"best"', b'"edited"'))
    from opentine._lineage import read_folder
    from opentine._lineage_selection import opened

    assert opened(read_folder(lineage)) == []


def _rsi_roles(room, *, optimizer_selector: bool = False) -> None:
    from tests.key_roles_helpers import pin_roles
    from tests.regions_helpers import pin_regions, policy_role

    store = room.repo / ".tine"
    extra = f'optimizer = ["{fingerprint(SELECTOR)}"]\n' if optimizer_selector else ""
    text = (
        f'version = 1\n[roles]\nscorer = ["{fingerprint(EVALER)}"]\n'
        f'runner = ["{fingerprint(PROMOTER)}"]\n' + policy_role() + selector_role() + extra
    )
    (store / "key-roles.toml").write_bytes(text.encode())
    pin_roles(store)
    pin_regions(room.repo)


def test_rsi_needs_an_accepting_record_by_a_pinned_selector(room, capsys):
    _rsi_roles(room)
    plan, reveal = write_plan(room.base, room.rows, max_candidates=2)
    lineage = room.repo / ".tine" / "lineage"
    from tests.tracks_helpers import tracked

    found = [tracked(room.repo, room.base / "tracks", RUN_B)]  # 0.93: equal drift tracks
    accept(lineage, plan_sha(plan), found, seed=PROMOTER)  # not a selector key
    code, row = _promote(room, capsys, plan, reveal, profile="rsi")
    assert code == 1 and "promote.selection-missing" in _codes(row)
    accept(lineage, plan_sha(plan), found, ["sha256:" + "c" * 64])
    code, row = _promote(room, capsys, plan, reveal, profile="rsi")
    assert code == 0, row.get("refusals")


def test_a_pinned_optimizer_key_cannot_sign_a_selection(room):
    _rsi_roles(room, optimizer_selector=True)
    lineage = room.repo / ".tine" / "lineage"
    with pytest.raises(SelectionError, match="optimizer"):
        accept(lineage, None, ["sha256:" + "1" * 64], repo=room.repo)


@pytest.mark.parametrize("bad", [
    {"candidates": [{"variant": "sha256:" + "1" * 64, "verdict": "rejected", "stage": "s1",
                     "reason": ""}]},
    {"candidates": [{"variant": "sha256:" + "1" * 64, "verdict": "rejected", "stage": "s9",
                     "reason": "x"}]},
    {"candidates": [{"variant": "sha256:" + "1" * 64, "verdict": "accepted", "stage": None,
                     "reason": ""}] * 2},
    {"candidates": []},
    {"candidates": [{"variant": "sha256:" + "1" * 64, "verdict": "accepted", "stage": None,
                     "reason": ""}], "rejects_segment": {"root": "ab" * 32, "count": 0}},
])  # fmt: skip
def test_malformed_selections_are_refused(room, bad):
    from opentine._lineage_selection import record as select

    stages = [{"name": "s1", "metric": "m", "comparator": ">=", "threshold": "0.5"}]
    with pytest.raises(SelectionError):
        select(key(SELECTOR), run=RUN_B, body={"stages": stages, **bad},
               store=room.base / "lineage", at=AT)  # fmt: skip


def test_lowering_a_stage_threshold_mid_run_is_flagged(room, capsys):
    lineage = room.repo / ".tine" / "lineage"
    selector = room.base / "selector.key"
    selector.write_text(SELECTOR, encoding="utf-8")
    stages = [{"name": "s1", "metric": "pass_rate", "comparator": ">=", "threshold": "0.5"}]
    rows = [{"variant": "sha256:" + "1" * 64, "verdict": "accepted", "stage": None,
             "reason": "best"}]  # fmt: skip
    common = ["lineage", "select", "--repo", room.repo.as_posix(), "--run", RUN_B, "--key",
              selector.as_posix(), "--loop", "evo", "--json"]  # fmt: skip
    first = write_body(room.base / "g1.json", {"candidates": rows, "stages": stages})
    code, row = _tine(capsys, *common, "--candidates", first.as_posix(), "--at", AT)
    assert code == 0 and row["advisories"] == [] and row["candidates"] == 1
    lowered = [{**stages[0], "threshold": "0.2"}]
    second = write_body(room.base / "g2.json", {"candidates": rows, "stages": lowered})
    code, row = _tine(capsys, *common, "--candidates", second.as_posix(),
                      "--at", "2026-11-01T12:30:00Z")  # fmt: skip
    assert code == 0 and [a["code"] for a in row["advisories"]] == [
        "advisory:selection.rule-changed"
    ]
    assert len(list((lineage / "selections").glob("*.json"))) == 2


def test_a_selection_claim_follows_its_published_shape(room):
    from opentine import schemas as _schemas

    row = accept(room.base / "lineage", "0" * 64, ["sha256:" + "1" * 64],
                 ["sha256:" + "2" * 64], segment={"root": "ab" * 32, "count": 5})  # fmt: skip
    claim = json.loads((room.base / "lineage" / "selections" / f"{row['selection']}.json")
                       .read_bytes())["claim"]  # fmt: skip
    assert _schemas.validate(claim, "opentine-lineage-selection-1")[1] == []
    assert row["candidates"] == 7 and row["rejected"] == 6
