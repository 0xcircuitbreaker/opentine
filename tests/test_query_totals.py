"""A total over ``tine query`` counts each run once: only runs that count are indexed."""

from __future__ import annotations

import os
import sqlite3
import time
from contextlib import closing
from dataclasses import replace

import pytest

from opentine import Recorder
from opentine._transcript_corpus import from_repo
from opentine._transcript_index import run_oids
from opentine.query import index as qi
from opentine.query.build import build, staleness
from opentine.query.sql import run as sql
from opentine.repository import Repo, _prune_roots
from opentine.repository._gc_prune import prune
from opentine.repository._holds import add as hold
from opentine.repository._live_runs import live, live_runs
from opentine.repository._prune_roots import all_roots, reachable
from tests.query_helpers import tine
from tests.query_totals_helpers import IMPORT_TOKENS, event, forget, stored_run, transcript

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
TOTAL = "SELECT SUM(cost) AS c, COUNT(*) AS n FROM "


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENTINE_AUTO_PACK", "off")
    return Repo.init(tmp_path / "r")


def rows(repo, text: str) -> list[dict]:
    return sql(qi.index_path(repo.path), text)["rows"]


def import_all(capsys, tmp_path, names) -> list[str]:
    runs = []
    for name in names:
        source = str(transcript(tmp_path / f"{name}.jsonl", name))
        code, body = tine(capsys, "import", source,
                          "--format", "claude-code-transcript", "--repo", "r",
                          "--price")  # fmt: skip
        assert code == 0, body
        runs.append(body["run"]["id"])
    return runs


def test_imported_transcripts_are_counted_once(capsys, repo, tmp_path):
    runs = import_all(capsys, tmp_path, ["one", "two", "three"])
    cost = sum(repo.load_run(run).total_cost for run in runs)
    stored = [oid for oid in repo.iter_oids() if oid.startswith("run:")]
    assert len(stored) == 9 and cost > 0  # each import also stored two earlier snapshots
    code, body = tine(capsys, "query", TOTAL + "steps", "--repo", "r")
    assert code == 0 and body["rows"] == [{"c": pytest.approx(cost), "n": 21}]
    assert rows(repo, "SELECT DISTINCT status FROM runs") == [{"status": "completed"}]
    assert {row["oid"] for row in rows(repo, "SELECT oid FROM runs")} == set(runs)


def test_imported_steps_have_tokens_and_no_1970(capsys, repo, tmp_path):
    (run,) = import_all(capsys, tmp_path, ["one"])
    build(repo)
    found = rows(repo, "SELECT SUM(input_tokens) AS tin, SUM(output_tokens) AS tout,"
                 " SUM(cache_read_tokens) AS reads, SUM(cache_write_tokens) AS writes,"
                 " MIN(time_unix) AS first, SUM(time_unix IS NULL) AS untimed"
                 " FROM steps")  # fmt: skip
    assert found == [{**IMPORT_TOKENS, "first": 1796119200.0, "untimed": 1}]
    breakdown = repo.load_run(run).cost_breakdown()  # what ``tine cost`` prints
    assert (breakdown.input_tokens, breakdown.output_tokens) == (3900, 150)


def _recorded(repo, ref: str, events: int = 3) -> tuple[str, str]:
    """``(running snapshot, final run)`` of a recording whose reflog names both."""
    recorder = Recorder.start(repo, ref=ref, capture=False)
    recorder.import_events([event(n) for n in range(events)], trusted_billing=True)
    return recorder.run_id, recorder.finalize()


def test_a_snapshot_only_the_reflog_names_is_left_out(repo):
    snapshot, final = _recorded(repo, "heads/a")
    assert snapshot in reachable(repo, all_roots(repo))  # prune keeps it for ``tine undo``
    now = live(repo)
    assert now.runs == [final] and snapshot in now.superseded
    build(repo)
    assert rows(repo, TOTAL + "steps") == [{"c": 3.0, "n": 3}]


def test_a_named_snapshot_stays_and_unique_steps_counts_each_step_once(repo):
    snapshot, final = _recorded(repo, "heads/a")
    hold(repo, snapshot)
    assert live_runs(repo) == sorted([snapshot, final])
    build(repo)
    assert rows(repo, TOTAL + "steps") == [{"c": 6.0, "n": 6}]
    assert rows(repo, TOTAL + "unique_steps") == [{"c": 3.0, "n": 3}]


def test_a_fork_is_a_run_and_its_shared_steps_add_up_once(capsys, repo):
    _, final = _recorded(repo, "heads/a")
    fork = Recorder.resume(repo, final, ref="heads/a").fork(
        repo.get(final).payload()["events"][-1], ref="heads/b"
    )
    assert live_runs(repo) == sorted([final, fork.run_id])  # same steps, not a snapshot
    fork.append(event(9, cost=0.5))
    build(repo)
    assert rows(repo, TOTAL + "steps") == [{"c": 6.5, "n": 7}]
    assert rows(repo, TOTAL + "unique_steps") == [{"c": 3.5, "n": 4}]
    assert rows(repo, "SELECT runs, COUNT(*) AS n FROM unique_steps GROUP BY runs") == [
        {"runs": 1, "n": 1}, {"runs": 2, "n": 3}]  # fmt: skip
    code, body = tine(capsys, "stats", "--repo", "r", "--group-by", "model")
    assert code == 0 and body["totals"]["runs"] == 2
    assert body["totals"]["cost_total"] == body["groups"][0]["cost_total"] == 3.5


def test_recordings_that_part_ways_are_both_kept(repo):
    base = Recorder.start(repo, ref="heads/a", capture=False)
    base.append(event(0))
    other = Recorder.resume(repo, base.run_id, ref="heads/b")
    repo.update_ref("heads/b", base.run_id)
    base.append(event(1))
    other.append(replace(event(1), span_id="other", outputs={"other": 1}))
    left, right = base.finalize(), other.finalize()
    (repo.path / "refs" / "heads" / "a").unlink()  # only its reflog names the first now
    assert live_runs(repo) == sorted([left, right])


def test_the_index_covers_what_prune_keeps(repo):
    kept = stored_run(repo, "kept")
    only_logged = stored_run(repo, "logged")
    (repo.path / "refs" / "heads" / "logged").unlink()
    held = stored_run(repo, "held", ref=False)
    hold(repo, held)
    lost = stored_run(repo, "lost", ref=False)
    build(repo)
    indexed = {row["oid"] for row in rows(repo, "SELECT oid FROM runs")}
    assert indexed == {kept, only_logged, held}
    # The derived files under .tine name runs too, and keep none of them alive.
    (repo.path / "index").mkdir()
    (repo.path / "index" / "search.sqlite").write_text(lost)
    (repo.path / "integrity").mkdir()
    (repo.path / "integrity" / "canary-index.sqlite").write_text(lost)
    old = time.time() - 40 * 86400
    for path in (repo.path / "objects").rglob("*"):
        if path.is_file():
            os.utime(path, (old, old))
    prune(repo, delete=True)
    assert not repo.has(lost) and all(repo.has(run) for run in indexed)


def test_a_query_index_does_not_keep_a_run_alive(repo):
    run = stored_run(repo, "gone")
    build(repo)
    forget(repo, "heads/gone")
    assert live_runs(repo) == [] and run not in reachable(repo, all_roots(repo))
    assert staleness(repo)["reasons"] == ["refs, logs or records changed since the build"]
    build(repo, fresh=False)
    assert rows(repo, "SELECT COUNT(*) AS n FROM steps") == [{"n": 0}]


def test_an_index_of_an_older_version_is_rebuilt_by_the_next_query(capsys, repo):
    stored_run(repo, "a")
    build(repo)
    with closing(sqlite3.connect(qi.index_path(repo.path))) as db:
        db.execute("DROP TABLE steps")
        db.execute("UPDATE meta SET value = 'opentine-query-index/1' WHERE key = 'format'")
        db.commit()
    code, body = tine(capsys, "query", TOTAL + "steps", "--repo", "r")
    assert code == 0 and body["stale"] is False and body["rows"] == [{"c": 1.0, "n": 1}]


def test_unreadable_git_links_are_reported_and_the_query_still_answers(repo, monkeypatch):
    from opentine import _git_link, _git_scan

    def broken(*args, **kwargs):
        raise _git_link.GitLinkError("git is not installed")

    stored_run(repo, "a")
    monkeypatch.setattr(_prune_roots, "in_git_checkout", lambda worktree: True)
    monkeypatch.setattr(_git_scan, "git_matches", broken)
    build(repo)
    (reason,) = staleness(repo)["reasons"]
    assert "not every root could be read" in reason and "git is not installed" in reason
    assert rows(repo, TOTAL + "steps") == [{"c": 1.0, "n": 1}]


def test_a_run_a_git_note_names_is_indexed(repo, monkeypatch):
    from opentine import _git_scan

    run = stored_run(repo, "a", ref=False)
    assert live_runs(repo) == []
    monkeypatch.setattr(_prune_roots, "in_git_checkout", lambda worktree: True)
    monkeypatch.setattr(_git_scan, "git_matches", lambda *a: {run.encode()})
    assert live_runs(repo) == [run]


def test_stats_corpora_datasets_and_search_leave_superseded_snapshots_out(capsys, repo):
    from opentine._dataset_select import candidates
    from opentine.mcp.recall import recall_index
    from opentine.repository._search_index import rebuild

    snapshot, final = _recorded(repo, "heads/a")
    unnamed = stored_run(repo, "unnamed", ref=False)
    code, body = tine(capsys, "stats", "--repo", "r")
    assert code == 0 and body["totals"]["runs"] == 1 and body["totals"]["cost_total"] == 3.0
    assert body["store"]["objects"] == len(repo.iter_oids())  # the store is counted whole
    both = sorted([final, unnamed])  # a corpus also holds runs no ref names
    assert run_oids(repo) == both and sorted(from_repo(repo)) == both
    assert candidates(repo, "all") == both
    rebuild(repo)
    assert {r.run_id for r in repo.search("", successful_only=False)} == set(both)
    found = [r["run_id"] for r in recall_index(repo, final.split(":")[2])["results"]]
    assert found == [final] and snapshot not in found
