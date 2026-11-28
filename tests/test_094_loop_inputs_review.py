"""0.94 review: a loop holding only its optimizer key, and any fresh key it can make,
cannot show disjointness, record a verified issue or rate its own runs as an end user."""

from __future__ import annotations

import json

import pytest

from opentine import _data_lineage as dl
from opentine import _issue_addresses as ia
from opentine import _issue_record as ir
from opentine._data_fingerprint import describe
from opentine._promote_issues import CODE, findings
from tests._auth_helpers import call
from tests.issues_helpers import AT, SEEDS, failing, put_run, world
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import key
from tests.test_094_disjoint import RULE, VARIANT, _eval, eval_items
from tests.test_094_feedback import T, _served

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

FRESH = "5a" * 32  # a key the loop generated: pinned to no role at all


def test_a_fresh_key_derivation_does_not_show_disjointness(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch, extra=RULE)
    issue = ir.record(repo, title="refund crash", evidence=failing(repo, 3),
                      key=key(SEEDS["reviewer"]), at=AT)["issue"]  # fmt: skip
    candidate = put_run(repo, "the patched agent", "patched")
    ia.record(repo, variant=VARIANT, run=candidate, issues=[issue], key=key(SEEDS["optimizer"]),
              at=AT)  # fmt: skip
    folders = _eval(tmp_path, candidate, "fresh-set")
    # the loop signs fingerprints of some other, harmless items for the eval dataset digest
    described = describe(eval_items("fresh-set")) | {"fingerprints": ["t:" + "0" * 32]}
    dl.derive(repo, "import", described, key(FRESH), AT, source="https://x.invalid/f")
    refused, _ = findings({}, repo.path, candidate, folders)
    assert [r["code"] for r in refused] == [CODE] and "curator" in refused[0]["detail"]
    dl.derive(repo, "import", describe(eval_items("fresh-set")), key(SEEDS["curator"]), AT,
              source="https://x.invalid/c")  # fmt: skip
    assert findings({}, repo.path, candidate, folders) == ([], [])


def test_a_fresh_key_issue_is_not_verified_and_cannot_be_cited(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch)
    row = ir.record(repo, title="made up", evidence=failing(repo, 2), key=key(FRESH), at=AT)
    found = ir.find(repo, row["issue"])
    assert [r["verification"] for r in found] != ["verified"]
    with pytest.raises(ValueError, match="no verified record"):
        ia.check(repo, [row["issue"]])


def test_a_feedback_token_may_not_rate_a_run_its_own_agent_authored(tmp_path, monkeypatch):
    _, (run, other), app = _served(tmp_path, monkeypatch)
    app.tokens.note_authors("acme", [run], "LOOP-1 ")
    app.service.authors_of = app.tokens.authors_of
    secret, _ = app.tokens.mint("acme", "write", ["*"], ttl=3600, role="feedback",
                                agent="loop-1")  # fmt: skip
    status, _, body = call(app, "POST", T + "/feedback", {"run": run, "rating": 5}, secret)
    assert status == 403 and json.loads(body)["code"] == "feedback.self"
    assert call(app, "POST", T + "/feedback", {"run": other, "rating": 5}, secret)[0] == 201


def test_a_record_time_that_is_not_an_rfc3339_instant_is_refused(tmp_path, monkeypatch, capsys):
    from tests.promote_helpers import write_key
    from tests.test_086_promote_plan import _tine

    repo = world(tmp_path, monkeypatch)
    run = failing(repo, 1)[0]
    write_key(tmp_path / "rev.key", SEEDS["reviewer"])
    r = ("--key", (tmp_path / "rev.key").as_posix(), "--repo", repo.path.parent.as_posix(),
         "--json")  # fmt: skip
    for at in ("9999-99-99T99:99:99Z", "0000-ever\n", "2027-05-01T10:00:00+05:00"):
        code, _ = _tine(capsys, "feedback", "add", run, "--rating", "5", "--at", at, *r)
        assert code != 0, at
        code, _ = _tine(capsys, "issue", "record", "--title", "t", "--run", run, "--at", at, *r)
        assert code != 0, at
    assert ir.issues(repo) == []
    code, _ = _tine(capsys, "feedback", "add", run, "--rating", "5", "--at", AT, *r)
    assert code == 0
