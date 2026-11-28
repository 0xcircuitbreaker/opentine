"""0.94: signed issue records, scheduled clustering with an injected clock, the CLI."""

from __future__ import annotations

import pytest

from opentine import _containment_records as records
from opentine import _feedback as fb
from opentine import _issue_record as ir
from opentine import _issue_sweep as sw
from tests.issues_helpers import AT, SEEDS, failing, put_run, world
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import fingerprint, key, write_key
from tests.test_086_promote_plan import _tine  # validates every --json output

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

T0 = "2027-05-01T00:00:00Z"
T1 = "2027-05-01T00:59:59Z"  # 3599 s later: not due under --every 3600
T2 = "2027-05-01T01:00:00Z"
LABELLED: list[dict] = []


def labeller(cluster: dict) -> dict:
    """A test plugin that names clusters (the only way a cluster gets a model label)."""
    LABELLED.append(cluster)
    return {
        "title": f"label of {cluster['size']}",
        "model": "local:namer",
        "digest": "sha256:" + "ab" * 32,
    }


def test_a_record_is_signed_held_and_verified(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch)
    runs = failing(repo, 3)
    row = ir.record(repo, title="refunds crash", evidence=runs, key=key(SEEDS["reviewer"]), at=AT)
    assert row["evidence"] == sorted(runs) and row["fingerprints"] > 0
    [found] = ir.issues(repo)
    assert (found["issue"], found["verification"]) == (row["issue"], "verified")
    with pytest.raises(ValueError, match="already recorded"):
        ir.record(repo, title="again", evidence=runs[::-1], key=key(SEEDS["curator"]), at=AT)
    from opentine.repository._holds import holds_path, read_holds

    assert any(h["target"] == f"{ir.HOLD}{row['issue']}" for h in read_holds(holds_path(repo)))


def test_an_optimizer_cannot_record_and_a_forged_record_does_not_verify(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch)
    runs = failing(repo, 2)
    with pytest.raises(PermissionError):
        ir.record(repo, title="mine", evidence=runs, key=key(SEEDS["optimizer"]), at=AT)
    claim = {"convention": ir.CLAIM, "issue": ir.issue_id(runs, None), "title": "forged",
             "evidence": sorted(runs), "recipe": None, "recipe_digest": None, "labeller": None,
             "fingerprints": [], "source": "runs", "recorder": fingerprint(SEEDS["reviewer"]),
             "at": AT}  # fmt: skip
    records.record(repo, runs[0], claim, key(SEEDS["optimizer"]), "dataset-record:issue:x")
    own = dict(claim, recorder=fingerprint(SEEDS["optimizer"]))
    records.record(repo, runs[0], own, key(SEEDS["optimizer"]), "dataset-record:issue:y")
    states = sorted(r["verification"] for r in ir.issues(repo))
    assert states == ["unsigned: the signature does not verify or names another key",
                      "unverified: signed by an optimizer key"]  # fmt: skip
    bad = dict(claim, issue="iss-" + "0" * 16)
    records.record(repo, runs[0], bad, key(SEEDS["reviewer"]), "dataset-record:issue:z")
    assert "malformed" in {r["verification"] for r in ir.issues(repo)}


def test_feedback_issues_skip_agent_feedback(tmp_path, monkeypatch, capsys):
    repo = world(tmp_path, monkeypatch)
    runs = failing(repo, 3)
    write_key(tmp_path / "rev.key", SEEDS["reviewer"])
    r = ("--repo", repo.path.parent.as_posix(), "--json")
    fb.sign(repo, runs[0], 1, key(SEEDS["optimizer"]), AT)  # agent class: never counts
    code, body = _tine(capsys, "issue", "record", "--title", "bad", "--from-feedback", "--key",
                       (tmp_path / "rev.key").as_posix(), "--at", AT, *r)  # fmt: skip
    assert code == 1
    fb.sign(repo, runs[1], 2, key(SEEDS["reviewer"]), AT)
    code, body = _tine(capsys, "issue", "record", "--title", "bad", "--from-feedback", "--key",
                       (tmp_path / "rev.key").as_posix(), "--at", AT, *r)  # fmt: skip
    assert code == 0 and body["evidence"] == [runs[1]]
    code, body = _tine(capsys, "issue", "list", *r)
    assert code == 0 and [i["verification"] for i in body["issues"]] == ["verified"]


def test_a_cluster_issue_records_its_recipe(tmp_path, monkeypatch, capsys):
    repo = world(tmp_path, monkeypatch)
    failing(repo, 4)
    for i in range(4):
        put_run(repo, f"weather question {i}: will it rain in the valley tomorrow", "maybe")
    code, body = _tine(capsys, "transcripts", "cluster", "--k", "2", "--seed", "3", "--repo",
                       repo.path.parent.as_posix(), "--json")  # fmt: skip
    assert code == 0
    cluster = body["clusters"][0]
    write_key(tmp_path / "rev.key", SEEDS["reviewer"])
    code, body = _tine(capsys, "issue", "record", "--title", "c", "--cluster", cluster["id"],
                       "--k", "2", "--seed", "3", "--key", (tmp_path / "rev.key").as_posix(),
                       "--at", AT, "--repo", repo.path.parent.as_posix(), "--json")  # fmt: skip
    assert code == 0, body
    assert body["evidence"] == sorted(cluster["members"]) and body["recipe_digest"]
    [row] = ir.issues(repo)
    recipe = row["_claim"]["recipe"]
    assert (recipe["k"], recipe["seed"], recipe["cluster"]) == (2, 3, cluster["id"])
    assert row["recipe_digest"] == ir.recipe_digest(recipe)


def test_a_sweep_runs_on_its_schedule_by_the_injected_clock(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch)
    failing(repo, 4)
    for i in range(4):
        put_run(repo, f"weather question {i}: will it rain in the valley tomorrow", "maybe")
    signer = key(SEEDS["reviewer"])
    first = sw.sweep(repo, key=signer, now=T0, every=3600, k=2, seed=1)
    assert first["due"] and first["new"] == 8 and len(first["recorded"]) == 2
    assert {r["verification"] for r in ir.issues(repo)} == {"verified"}
    assert not sw.sweep(repo, key=signer, now=T1, every=3600, k=2, seed=1)["due"]
    again = sw.sweep(repo, key=signer, now=T2, every=3600, k=2, seed=1)
    assert again["due"] and again["new"] == 0 and again["recorded"] == []
    with pytest.raises(ValueError, match="clock moved back"):
        sw.sweep(repo, key=signer, now=T0, every=3600, k=2, seed=1)
    for i in range(2):
        put_run(repo, f"login loop {i}: the password page reloads forever", "stuck")
    LABELLED.clear()
    later = sw.sweep(repo, key=signer, now="2027-05-01T02:00:00Z", every=3600, k=3, seed=1,
                     labeller="tests.test_094_issues:labeller")  # fmt: skip
    assert later["new"] == 2 and later["recorded"], later
    assert LABELLED and all(r["title"].startswith("label of") for r in later["recorded"])
    labelled = [r for r in ir.issues(repo) if r["labeller"]]
    assert labelled[0]["labeller"]["plugin"] == "tests.test_094_issues:labeller"


def test_a_sweep_refuses_a_broken_state_or_an_optimizer_key(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch)
    failing(repo, 2)
    state = tmp_path / "state.json"
    state.write_bytes(b'{"format": "something else"}')
    with pytest.raises(ValueError, match="refusing to reset"):
        sw.sweep(repo, key=key(SEEDS["reviewer"]), now=T0, every=60, state=state)
    state.unlink()
    with pytest.raises(PermissionError):
        sw.sweep(repo, key=key(SEEDS["optimizer"]), now=T0, every=60, state=state, k=1)
    with pytest.raises(ValueError):
        sw.sweep(repo, key=key(SEEDS["reviewer"]), now="tomorrow", every=60, state=state)


def test_the_sweep_cli_prints_its_schema(tmp_path, monkeypatch, capsys):
    repo = world(tmp_path, monkeypatch)
    failing(repo, 3)
    write_key(tmp_path / "rev.key", SEEDS["reviewer"])
    argv = (
        "issue",
        "sweep",
        "--every",
        "60",
        "--k",
        "1",
        "--key",
        (tmp_path / "rev.key").as_posix(),
        "--repo",
        repo.path.parent.as_posix(),
        "--json",
    )
    code, body = _tine(capsys, *argv, "--now", T0)
    assert code == 0 and body["due"] and len(body["recorded"]) == 1
    code, body = _tine(capsys, *argv, "--now", T0)
    assert code == 0 and not body["due"]
