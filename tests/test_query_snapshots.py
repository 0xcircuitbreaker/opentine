"""Snapshots of one recording: counted once whatever names them, never hiding text."""

from __future__ import annotations

import json
import re
import shutil
import subprocess

import pytest

from opentine import Recorder, _git_link, _git_scan
from opentine._transcript_corpus import from_repo
from opentine.graph import Run, RunStatus, StepKind
from opentine.query import index as qi
from opentine.query import transcripts as qt
from opentine.query.build import build, fill_clusters, staleness
from opentine.query.sql import run as sql
from opentine.repository import Repo
from opentine.repository._holds import add as hold
from opentine.repository._hybrid import _runs
from opentine.repository._live_runs import distinct_runs, live, live_runs
from opentine.repository._search_index import rebuild
from tests.query_helpers import tine
from tests.query_totals_helpers import event, stored_run, transcript

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
needs_git = pytest.mark.skipif(not shutil.which("git"), reason="needs git")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENTINE_AUTO_PACK", "off")
    return Repo.init(tmp_path / "r")


def rows(repo, text: str) -> list[dict]:
    return sql(qi.index_path(repo.path), text)["rows"]


def total(repo) -> tuple[float, int]:
    """``(SUM(cost), runs)`` over ``steps`` of an index brought up to date."""
    build(repo, fresh=False, clusters=False)
    (row,) = rows(repo, "SELECT SUM(cost) AS c, COUNT(DISTINCT run) AS n FROM steps")
    return row["c"], row["n"]


def recorder(repo, ref: str = "heads/a"):
    return Recorder.start(repo, ref=ref, capture=False)


def commit(folder, message: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run(["git", *identity, "commit", "-q", "--allow-empty", "-F", "-"], cwd=folder,
                   input=message.encode("utf-8"), check=True)  # fmt: skip


@pytest.fixture
def checkout(repo):
    folder = repo.path.parent
    subprocess.run(["git", "init", "-q", str(folder)], check=True)
    return folder


@needs_git
def test_commit_trailers_on_a_running_recording_count_it_once(repo, checkout):
    session = recorder(repo)
    for n in range(4):
        session.append(event(n))
        commit(checkout, f"work {n}\n\nTine-Run: {session.run_id}\n")
    assert total(repo) == (4.0, 1)
    final = session.finalize()
    assert total(repo) == (4.0, 1) and live_runs(repo) == [final]


def test_an_evaluation_after_each_step_counts_the_run_once(capsys, repo):
    session, judged = recorder(repo), []
    for n in range(3):
        session.append(event(n))
        judged.append(session.run_id)
        session.evaluate({"q": 0.5}, evaluator="ci")
    final = session.finalize()
    assert total(repo) == (3.0, 1)
    _, body = tine(capsys, "stats", "--repo", "r")
    assert (body["totals"]["runs"], body["totals"]["steps_total"]) == (1, 3)
    # What was said about a snapshot still leads to the run it became ...
    became = {row["oid"]: row["run"] for row in rows(repo, "SELECT * FROM superseded_runs")}
    assert {run: became[run] for run in judged} == dict.fromkeys(judged, final)
    # ... and a corpus keeps the run the evaluation is about.
    assert set(distinct_runs(repo)) == {*judged, final}


def test_a_tagged_run_saved_after_each_step_counts_once(repo):
    run = Run(id="saved", model_info="m", created_at=1.0e9, metadata={"k": "v"}, tags=["t"])
    for n in range(3):
        run.add_step(StepKind.model, {"q": n}, {"a": n}, cost=1.0)
        repo.put_run(run, ref="heads/saved")
    run.status = RunStatus.completed
    final = repo.put_run(run, ref="heads/saved").run_id
    assert total(repo) == (3.0, 1) and live_runs(repo) == [final]


def test_an_import_that_is_resumed_counts_once(capsys, repo, tmp_path):
    source = str(transcript(tmp_path / "s.jsonl", "s"))
    code, body = tine(capsys, "import", source, "--format", "claude-code-transcript",
                      "--repo", "r", "--price")  # fmt: skip
    assert code == 0
    imported = body["run"]["id"]
    cost = repo.load_run(imported).total_cost
    Recorder.resume(repo, imported, ref="heads/main").append(event(9))
    assert total(repo) == (pytest.approx(cost + 1.0), 1)


def test_a_remote_tracking_ref_does_not_count_a_snapshot_again(repo):
    session = recorder(repo)
    session.append(event(0))
    repo.update_ref("remotes/origin/heads/a", session.run_id)
    session.append(event(1))
    assert total(repo) == (2.0, 1)
    repo.update_ref("tags/v1", live_runs(repo)[0])
    session.append(event(2))
    assert total(repo) == (5.0, 2)  # a tag asks for that run: ``unique_steps`` says 3


def test_a_ref_moved_back_to_a_snapshot_with_the_same_steps_counts_once(repo):
    session = recorder(repo)
    for n in range(3):
        session.append(event(n))
    snapshot, final = session.run_id, session.finalize()
    assert total(repo) == (3.0, 1)
    repo.update_ref("heads/a", snapshot)
    assert total(repo) == (3.0, 1)
    assert live(repo).superseded[final] == snapshot


def saved_twice(repo, n: int) -> tuple[str, str]:
    """A run saved again on the same ref with another prompt and the same step."""
    run = Run(id=f"r{n}", model_info="m", created_at=1.0e9 + n, user_prompt=f"alpha {n}")
    run.status = RunStatus.completed
    run.add_step(StepKind.model, {"q": n}, {"a": n}, cost=1.0)
    old = repo.put_run(run, ref=f"heads/r{n}").run_id
    run.user_prompt = f"omega {n}"
    return old, repo.put_run(run, ref=f"heads/r{n}").run_id


def test_an_edited_prompt_neither_doubles_a_total_nor_hides_the_first(repo):
    pairs: list[tuple[str, str]] = []
    while len({old > new for old, new in pairs}) < 2:  # either id may be the larger
        pairs.append(saved_twice(repo, len(pairs)))
    assert total(repo) == (len(pairs), len(pairs))
    assert live_runs(repo) == sorted(new for _, new in pairs)
    texts = from_repo(repo)
    assert all(f"alpha {n}" in texts[old] for n, (old, _) in enumerate(pairs))
    assert len(texts) == 2 * len(pairs)


def test_a_later_unnamed_run_cannot_hide_a_prompt(repo):
    run = Run(id="r", model_info="m", created_at=1.0e9, user_prompt="alpha")
    run.add_step(StepKind.model, {"q": 0}, {"a": 0})
    old = repo.put_run(run).run_id
    run.user_prompt = "omega"
    run.add_step(StepKind.model, {"q": 1}, {"a": 1})
    repo.put_run(run)
    assert "alpha" in from_repo(repo)[old]


def test_an_interrupted_run_is_found_after_its_ref_moved(repo):
    session = recorder(repo, "heads/main")
    session.append(event(0))
    interrupted = session.run_id
    other = stored_run(repo, "other", ref=False)
    repo.update_ref("heads/main", other)
    rebuild(repo)
    found = {r.run_id for r in repo.search("", successful_only=False)}
    assert found == {interrupted, other} == set(live_runs(repo)) == set(_runs(repo, False))
    hold(repo, interrupted)
    repo.update_ref("heads/main", interrupted)
    final = Recorder.resume(repo, interrupted, ref="heads/main").finalize()
    rebuild(repo)
    found = {r.run_id for r in repo.search("", successful_only=False)}
    assert found == {interrupted, final, other}  # the hold asks for it


@needs_git
def test_trailers_are_read_from_a_history_over_the_output_limit(repo, checkout, monkeypatch):
    run = stored_run(repo, "a", ref=False)
    commit(checkout, "x" * 4000)
    commit(checkout, f"work\n\nTine-Run: {run}\n")
    commit(checkout, "y" * 4000)
    monkeypatch.setattr(_git_link, "MAX_OUTPUT", 1000)
    build(repo, clusters=False)
    assert staleness(repo) == {"exists": True, "stale": False, "reasons": []}
    assert live_runs(repo) == [run]
    monkeypatch.setattr(_git_scan, "CHUNK", 7)  # no id fits in one chunk
    assert live_runs(repo) == [run]


@needs_git
def test_a_failing_git_says_why_and_gives_no_prune_advice(repo, checkout):
    with pytest.raises(_git_link.GitLinkError, match="nosuch"):
        _git_scan.git_matches(checkout, re.compile(b"x"), "cat-file", "blob", "nosuch")
    (checkout / ".git/HEAD").write_text("broken")
    build(repo, clusters=False)
    (reason,) = staleness(repo)["reasons"]
    assert "cannot read git trailers/notes" in reason and "prune" not in reason


@pytest.mark.parametrize("replaced", [1, 9])
def test_clusters_of_a_replaced_index_are_not_kept(repo, monkeypatch, replaced):
    stored_run(repo, "r0")
    build(repo, clusters=False)
    real, calls = qt.cluster_rows, []

    def meanwhile(*args):
        found = real(*args)
        calls.append(1)
        if len(calls) <= replaced:
            stored_run(repo, f"r{len(calls)}")
            build(repo, fresh=False, clusters=False)
        return found

    monkeypatch.setattr(qt, "cluster_rows", meanwhile)
    fill_clusters(repo)
    state = qi.read_meta(qi.index_path(repo.path))["clusters"]
    clustered = rows(repo, "SELECT COUNT(*) AS n FROM transcript_clusters")[0]["n"]
    assert (state, clustered) == (("built", 2) if replaced == 1 else ("pending", 0))
    counts = json.loads(qi.read_meta(qi.index_path(repo.path))["counts"])
    assert counts["transcript_clusters"] == clustered
