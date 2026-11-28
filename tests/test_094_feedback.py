"""0.94: feedback claims with an identity class, the serve feedback route and import."""

from __future__ import annotations

import json

import pytest

from opentine import _containment_records as records
from opentine import _feedback as fb
from opentine.remote import _feedback_http
from tests._auth_helpers import call, make_app
from tests.issues_helpers import AT, SEEDS, failing, world
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import fingerprint, key, write_key
from tests.test_086_promote_plan import _tine  # validates every --json output

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

T = "/v1/tenants/acme"


def _served(tmp_path, monkeypatch, n=2):
    """A repository and a serve root holding the same runs."""
    repo = world(tmp_path, monkeypatch)
    runs = failing(repo, n)
    app = make_app(tmp_path / "remote")
    admin = app.service.authenticate({"authorization": "Bearer admin-token"})
    app.service.install_pack(admin, "acme", repo.pack())
    return repo, runs, app


def test_classes_are_recomputed_and_agent_feedback_never_counts(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch)
    run, other = failing(repo, 2)
    assert fb.sign(repo, run, 1, key(SEEDS["reviewer"]), AT)["class"] == "operator"
    assert fb.sign(repo, run, 5, key(SEEDS["optimizer"]), AT)["counts"] is False  # self-praise
    assert fb.sign(repo, run, 5, key(SEEDS["stranger"]), AT)["class"] == "agent"
    with pytest.raises(ValueError, match="duplicate"):
        fb.sign(repo, run, 2, key(SEEDS["reviewer"]), "2027-05-02T00:00:00Z")
    with pytest.raises(ValueError):
        fb.sign(repo, run, 6, key(SEEDS["reviewer"]), AT)
    # an optimizer forges an operator- and an end-user-class claim: both read as agent
    for kind, submitter, token in (
        ("operator", fingerprint(SEEDS["optimizer"]), None),
        ("end-user", "grant:x", {"grant": "x", "agent": "u", "tenant": "acme",
                                 "intake_sha256": "0" * 64, "received_at": AT}),
    ):  # fmt: skip
        claim = {"convention": fb.CLAIM, "run": other, "rating": 5, "note": "", "class": kind,
                 "submitter": submitter, "intake": token,
                 "signer": fingerprint(SEEDS["optimizer"]), "at": AT}  # fmt: skip
        records.record(repo, other, claim, key(SEEDS["optimizer"]), f"dataset-record:f:{kind}")
    # a replayed operator claim (same submitter and run, new record) counts once
    first = [r for r in fb.feedback(repo) if r["class"] == "operator"][0]
    replay = dict(records.read(repo, first["record"])["claim"], at="2027-05-03T00:00:00Z")
    records.record(repo, run, replay, key(SEEDS["reviewer"]), "dataset-record:f:replay")
    rows = fb.feedback(repo)
    assert [r["class"] for r in rows if r["run"] == other] == ["agent", "agent"]
    assert [(r["run"], r["class"]) for r in fb.counted(repo)] == [(run, "operator")]
    summary = {s["run"]: s for s in fb.summary(rows)}
    assert summary[run]["counted"] == 1 and summary[run]["mean"] == "1"
    assert summary[other] == {"run": other, "counted": 0, "ignored": 2, "mean": None}


def test_the_feedback_cli(tmp_path, monkeypatch, capsys):
    repo = world(tmp_path, monkeypatch)
    run = failing(repo, 1)[0]
    r = ("--repo", repo.path.parent.as_posix(), "--json")
    write_key(tmp_path / "opt.key", SEEDS["optimizer"])
    code, body = _tine(capsys, "feedback", "add", run, "--rating", "5", "--key",
                       (tmp_path / "opt.key").as_posix(), "--at", AT, *r)  # fmt: skip
    assert code == 0 and (body["class"], body["counts"]) == ("agent", False)
    code, body = _tine(capsys, "feedback", "add", run, "--rating", "4", "--key",
                       (tmp_path / "opt.key").as_posix(), "--at", AT, *r)  # fmt: skip
    assert code == 1
    code, body = _tine(capsys, "feedback", "list", *r)
    assert code == 0 and body["summary"][0]["counted"] == 0


def test_a_feedback_token_posts_one_rating_per_run_and_nothing_else(tmp_path, monkeypatch):
    repo, (run, other), app = _served(tmp_path, monkeypatch)
    secret, record = app.tokens.mint("acme", "write", ["*"], ttl=3600, role="feedback",
                                     agent="end-user-7")  # fmt: skip
    assert record["role"] == "feedback"
    status, _, body = call(app, "POST", T + "/feedback", {"run": run, "rating": 2}, secret)
    assert status == 201, body
    status, _, body = call(app, "POST", T + "/feedback", {"run": run, "rating": 5}, secret)
    assert status == 409 and json.loads(body)["code"] == "feedback.duplicate"
    missing = "run:sha256:" + "f" * 64
    assert call(app, "POST", T + "/feedback", {"run": missing, "rating": 1}, secret)[0] == 404
    assert call(app, "POST", T + "/feedback", {"run": other, "rating": 9}, secret)[0] == 400
    assert call(app, "POST", T + "/feedback", {"run": other, "x": 1}, secret)[0] == 400
    for method, path, payload in (("GET", T + "/refs", None),
                                  ("POST", T + "/fetch", {"wants": [run]}),
                                  ("GET", T + "/feedback", None)):  # fmt: skip
        assert call(app, method, path, payload, secret)[0] in (403, 404), path
    writer, _ = app.tokens.mint("acme", "write", ["*"], ttl=3600)
    for token in (writer, "admin-token"):
        status, _, body = call(app, "POST", T + "/feedback", {"run": other, "rating": 1}, token)
        assert status == 403 and json.loads(body)["code"] == "feedback.role"
    stored = _feedback_http.rows(tmp_path / "remote" / "objects", "acme")
    assert [s["row"]["rating"] for s in stored] == [2]


def test_import_signs_end_user_rows_with_an_operator_key(tmp_path, monkeypatch, capsys):
    repo, (run, other), app = _served(tmp_path, monkeypatch)
    secret, _ = app.tokens.mint("acme", "write", ["*"], ttl=3600, role="feedback", agent="u1")
    assert call(app, "POST", T + "/feedback", {"run": run, "rating": 1, "note": "slow"},
                secret)[0] == 201  # fmt: skip
    root = tmp_path / "remote"
    with pytest.raises(PermissionError):
        fb.import_rows(repo, root, "acme", key(SEEDS["optimizer"]), AT)
    # a row whose token is not a feedback token is refused, never signed
    writer, minted = app.tokens.mint("acme", "write", ["*"], ttl=3600)
    forged = {"run": other, "rating": 5, "note": "", "token": minted["id"], "agent": "",
              "tenant": "acme", "received_at": AT}  # fmt: skip
    folder = _feedback_http.folder(root / "objects", "acme")
    (folder / _feedback_http.row_name(minted["id"], other)).write_bytes(json.dumps(forged).encode())
    write_key(tmp_path / "rev.key", SEEDS["reviewer"])
    code, body = _tine(capsys, "feedback", "import", "--serve-root", root.as_posix(), "--tenant",
                       "acme", "--key", (tmp_path / "rev.key").as_posix(), "--at", AT,
                       "--repo", repo.path.parent.as_posix(), "--json")  # fmt: skip
    assert code == 0, body
    assert [i["class"] for i in body["imported"]] == ["end-user"]
    assert len(body["refused"]) == 1 and "not a feedback token" in body["refused"][0]["detail"]
    again = fb.import_rows(repo, root, "acme", key(SEEDS["reviewer"]), AT)
    assert again["imported"] == [] and all("duplicate" in r["detail"] or "not a feedback"
                                           in r["detail"] for r in again["refused"])  # fmt: skip
    [row] = fb.counted(repo)
    assert (row["run"], row["class"], row["rating"]) == (run, "end-user", 1)
