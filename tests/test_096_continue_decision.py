"""0.96: k-of-n continue decisions bound to (lineage, generation, case digest).

Hostile attempts: one approver deciding twice, the requester deciding for
itself, an optimizer key, a decision reused for another generation or case, a
decision over a case a defeater has since invalidated (stale), the candidate's
own key, and an unreadable trust bundle; the promotion gate refuses under rsi
and is advisory otherwise.
"""

from __future__ import annotations

import pytest

from opentine import _case, _threshold
from opentine import _continue_decision as cd
from tests.governance_helpers import (  # noqa: F401
    T0,
    add_generation,
    document,
    fpr,
    key,
    pin,
    world_fixture,
)
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def _where(world, case=None, generation=1, now=T0 + 3600):
    return {"lineage": "ref", "generation": generation, "case": case or world["case"],
            "now": now, "root": world["root"], "folder": world["lineage"]}  # fmt: skip


def _decide(world, name, requester=None, **kw):
    return cd.decide(world["repo"], key(name), requester=requester, **_where(world, **kw))


def test_two_distinct_approvers_meet_the_default_quorum(world):
    _decide(world, "a1", requester=fpr("optimizer"))
    assert not cd.tally(world["repo"], **_where(world))["ok"]
    _decide(world, "a2", requester=fpr("optimizer"))
    found = cd.tally(world["repo"], **_where(world))
    assert found["ok"] and found["counted"] == 2 and found["k"] == 2


def test_a_duplicate_decision_is_refused_and_counts_once(world):
    _decide(world, "a1")
    with pytest.raises(cd.ContinueError) as caught:
        _decide(world, "a1")
    assert caught.value.code == "continue.duplicate"


@pytest.mark.parametrize("name,code", [("optimizer", "continue.approver"),
                                       ("policy", "continue.approver"),
                                       ("stranger", "continue.approver")])  # fmt: skip
def test_only_pinned_approver_keys_decide(world, name, code):
    with pytest.raises(cd.ContinueError) as caught:
        _decide(world, name)
    assert caught.value.code == code


def test_a_requester_cannot_approve_itself(world):
    with pytest.raises(cd.ContinueError) as caught:
        _decide(world, "a1", requester=fpr("a1"))
    assert caught.value.code == "continue.self-approval"


def test_a_decision_for_another_generation_is_refused_and_never_reused(world):
    with pytest.raises(cd.ContinueError) as caught:
        _decide(world, "a1", generation=2)
    assert caught.value.code == "continue.binding"
    _decide(world, "a1"), _decide(world, "a2")
    other, _ = _case.create(world["repo"], key("policy"), document(world, title="again"),
                            now=T0 + 200)  # fmt: skip
    assert cd.tally(world["repo"], **_where(world, case=other))["counted"] == 0


def test_a_decision_over_an_invalidated_case_is_stale(world):
    _decide(world, "a1"), _decide(world, "a2")
    _threshold.determine(world["repo"], key("policy"), threshold="ai-rnd", lineage="ref",
                         generation=1, variant=world["variants"][1], observed="0.7",
                         evidence=[], now=T0 + 900)  # fmt: skip
    found = cd.tally(world["repo"], **_where(world))
    assert not found["ok"] and found["case_status"] == "invalid"
    assert {d["why"] for d in found["decisions"]} == {"stale: the case no longer verifies"}
    with pytest.raises(cd.ContinueError) as caught:
        _decide(world, "a3")
    assert caught.value.code == "continue.stale"


def test_the_quorum_comes_from_the_pinned_governance_section(world):
    pin(world["repo"], extra={"governance": {"version": 1, "k": 3}})
    _decide(world, "a1"), _decide(world, "a2")
    found = cd.tally(world["repo"], **_where(world))
    assert found["k"] == 3 and not found["ok"]
    _decide(world, "a3")
    assert cd.tally(world["repo"], **_where(world))["ok"]


def test_an_unreadable_bundle_leaves_no_approver(world):
    (world["repo"].path / "trust-bundle.note").write_bytes(b"not a bundle\n")
    found = cd.policy(world["repo"])
    assert found["approvers"] == set() and found["error"]


def _gate(world, profile):
    policy = {"profile": profile} if profile else {}
    return cd.findings(policy, world["root"], add_generation_run(world), world["lineage"],
                       now=T0 + 3600)  # fmt: skip


def add_generation_run(world):
    from tests.governance_helpers import RUNS

    if len(world["variants"]) < 3:
        add_generation(world, 2)
    return RUNS[2]


def test_promotion_of_generation_two_needs_a_quorum_under_rsi(world):
    _decide(world, "a1")
    refused, advised = _gate(world, "rsi")
    assert [r["code"] for r in refused] == [cd.CODE] and advised == []


def test_decisions_made_before_the_next_generation_let_it_through(world):
    _decide(world, "a1"), _decide(world, "a2")
    assert _gate(world, "rsi") == ([], [])
    # the new generation still defeats the case for anything else
    assert _case.verify(world["repo"], world["case"], now=T0, root=world["root"],
                        folder=world["lineage"])["status"] == "invalid"  # fmt: skip


def test_without_rsi_the_gate_is_advisory(world):
    refused, advised = _gate(world, None)
    assert refused == [] and [a["code"] for a in advised] == [f"advisory:{cd.CODE}"]


def test_the_gate_is_silent_without_rsi_or_any_case(tmp_path, monkeypatch):
    from opentine.repository import Repo
    from tests.governance_helpers import RUNS

    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    pin(repo)
    w = {"repo": repo, "lineage": tmp_path / "r" / ".tine" / "lineage", "variants": []}
    add_generation(w, 0), add_generation(w, 1)
    assert cd.findings({}, tmp_path / "r", RUNS[1], w["lineage"], now=T0) == ([], [])
    refused, _ = cd.findings({"profile": "rsi"}, tmp_path / "r", RUNS[1], w["lineage"], now=T0)
    assert [r["code"] for r in refused] == [cd.CODE]
    assert cd.findings({"profile": "rsi"}, tmp_path / "r", RUNS[0], w["lineage"],
                       now=T0) == ([], [])  # fmt: skip
