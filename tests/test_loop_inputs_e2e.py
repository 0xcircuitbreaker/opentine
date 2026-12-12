"""0.94 end to end: runs come in, a scheduled sweep and counted feedback make an issue,
a variant addresses it, an eval that reuses the evidence is refused, a disjoint eval
promotes, and every record verifies offline.

1. runs are ingested and a sweep at an injected instant clusters them into issues;
2. an end-user rating (serve feedback token, imported by an operator) and an
   optimizer's self-rating: only the first counts, and it makes the fixed issue;
3. ``lineage record --addresses`` cites the issue from the variant's mutation run;
4. with the pinned ``data.issue_disjoint`` rule, an eval generated from the evidence
   runs is refused with ``promote.eval-overlaps-issue``;
5. an eval over items with a curator's derivation record promotes;
6. the issue, feedback and citation records and the lineage verify offline.
"""

from __future__ import annotations

import json

import pytest

from opentine import _containment_records as records
from opentine import _data_lineage as dl
from opentine import _feedback as fb
from opentine import _issue_addresses as ia
from opentine import _issue_record as ir
from opentine import _issue_sweep as sw
from opentine import promotion as _promote
from opentine._data_fingerprint import describe
from opentine._lineage import record
from opentine._lineage_check import check, read_folder
from opentine.promotion.checks import load_policy
from tests._auth_helpers import call, make_app
from tests.issues_helpers import AT, SEEDS, put_run, world
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import APPROVER, PROMOTER, key, make_eval, policy
from tests.test_disjoint import eval_items

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

RULE = {"data": {"version": 1, "issue_disjoint": True}}


def _ingest(repo) -> tuple[list[str], list[str]]:
    bad = [put_run(repo, f"refund-crash-case {i}: the refund tool times out",
                   "I could not process the refund") for i in range(4)]  # fmt: skip
    good = [put_run(repo, f"weather question {i}: will it rain in the valley tomorrow", "maybe")
            for i in range(4)]  # fmt: skip
    return bad, good


def _promote_with(base, repo, candidate, current, folder_name, label="prod"):
    pol = load_policy(policy(base, require_holdout=False, min_n=30))
    signed = _promote.approve(key(APPROVER), candidate, label, state=base / "state", at=AT)
    (base / f"approve-{folder_name}.json").write_bytes(json.dumps(signed).encode())
    baseline = make_eval(base / f"{folder_name}-base", current, lambda i: i % 2 == 0,
                         dataset=folder_name)  # fmt: skip
    evals = make_eval(base / f"{folder_name}-cand", candidate, lambda i: i % 10 != 0,
                      dataset=folder_name)  # fmt: skip
    return _promote.promote(key(PROMOTER), pol, candidate, label, state=base / "state",
                            out=base / f"out-{folder_name}", baseline=baseline, evals=evals,
                            holdout=None, approvals=[base / f"approve-{folder_name}.json"],
                            at=AT, repo_path=repo.path.parent)  # fmt: skip


def test_loop_inputs_end_to_end(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch, extra=RULE)
    bad, good = _ingest(repo)

    # (1) the scheduled sweep: due at T0, not before the interval has passed
    reviewer = key(SEEDS["reviewer"])
    swept = sw.sweep(repo, key=reviewer, now="2027-05-01T00:00:00Z", every=3600, k=2, seed=1)
    assert swept["due"] and len(swept["recorded"]) == 2
    assert not sw.sweep(repo, key=reviewer, now="2027-05-01T00:30:00Z", every=3600)["due"]

    # (2) feedback: an end user through serve, the optimizer rating its own runs
    app = make_app(tmp_path / "remote")
    admin = app.service.authenticate({"authorization": "Bearer admin-token"})
    app.service.install_pack(admin, "acme", repo.pack())
    secret, _ = app.tokens.mint("acme", "write", ["*"], ttl=3600, role="feedback", agent="u9")
    for run in bad[:2]:
        assert call(app, "POST", "/v1/tenants/acme/feedback", {"run": run, "rating": 1},
                    secret)[0] == 201  # fmt: skip
    for run in good[:1]:
        fb.sign(repo, run, 1, key(SEEDS["optimizer"]), AT)  # agent class
    assert len(fb.import_rows(repo, tmp_path / "remote", "acme", reviewer, AT)["imported"]) == 2
    from_feedback = sorted(r["run"] for r in fb.counted(repo) if r["rating"] <= 2)
    assert from_feedback == sorted(bad[:2])
    issue = ir.record(repo, title="refunds crash", evidence=from_feedback, key=reviewer, at=AT,
                      source="feedback")["issue"]  # fmt: skip

    # (3) the variant addressing it, from its mutation run
    current, candidate = put_run(repo, "the holder"), put_run(repo, "the patched agent")
    lineage = repo.path / "lineage"
    row = record(key(SEEDS["optimizer"]), run=candidate, store=lineage, at=AT,
                 artifacts={"code_tree": "sha256:" + "9" * 64})  # fmt: skip
    ia.record(repo, variant=row["variant"], run=candidate, issues=[issue],
              key=key(SEEDS["optimizer"]), at=AT)  # fmt: skip

    # (4) an eval regenerated from the evidence runs is refused under the pinned rule
    dl.derive(repo, "generate", describe(eval_items("regen")), key(SEEDS["curator"]), AT,
              producing_runs=[bad[0]])  # fmt: skip
    with pytest.raises(_promote.PromotionRefused) as refused:
        _promote_with(tmp_path, repo, candidate, current, "regen")
    assert "promote.eval-overlaps-issue" in {r["code"] for r in refused.value.refusals}

    # (5) a disjoint eval, with a curator's derivation record, promotes
    dl.derive(repo, "import", describe(eval_items("fresh")), key(SEEDS["curator"]), AT,
              source="https://example.invalid/fresh")  # fmt: skip
    done = _promote_with(tmp_path, repo, candidate, current, "fresh")
    assert done["current"] == candidate
    assert not [a for a in done["advisories"] if "overlaps-issue" in a["code"]]

    # (6) offline: every record re-verifies from the object store and the lineage folder
    for convention in (ir.CLAIM, fb.CLAIM, ia.CLAIM):
        rows = records.scan(repo, (convention,))
        assert rows and all(r["signed"] for r in rows), convention
    assert check(read_folder(lineage), row["variant"], None)["ok"]
