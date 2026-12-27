"""``--refresh`` reads what changed: counted in objects read, never in seconds."""

from __future__ import annotations

import sqlite3

import pytest

from opentine.query import build as qb
from opentine.query import index as qi
from opentine.query import transcripts as qt
from opentine.query.sql import run as sql
from opentine.repository import Repo, _link_cache, store
from tests.query_helpers import tine
from tests.query_totals_helpers import contents, forget, stored_run

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENTINE_AUTO_PACK", "off")
    return Repo.init(tmp_path / "r")


@pytest.fixture
def reads(monkeypatch):
    """Every object read from a store, in order."""
    seen: list[str] = []
    real = store.read_object

    def counted(repo, oid):
        seen.append(oid)
        return real(repo, oid)

    monkeypatch.setattr(store, "read_object", counted)
    return seen


@pytest.mark.parametrize("before", [2, 12])
def test_a_refresh_reads_only_new_objects(capsys, repo, reads, before):
    for n in range(before):
        stored_run(repo, f"old{n}", costs=(1.0, 2.0))
    qb.build(repo)
    held = set(repo.iter_oids())
    stored_run(repo, "new", costs=(4.0, 8.0))
    fresh = set(repo.iter_oids()) - held
    reads.clear()
    code, body = tine(capsys, "query", "SELECT SUM(cost) AS c FROM steps", "--refresh",
                      "--repo", "r")  # fmt: skip
    assert code == 0 and body["stale"] is False and body["rows"] == [{"c": 3.0 * before + 12}]
    assert set(reads) <= fresh and len(reads) <= 2 * len(fresh)
    reads.clear()
    assert tine(capsys, "query", "SELECT 1 AS x", "--refresh", "--repo", "r")[0] == 0
    assert reads == []


def test_a_fork_of_a_long_run_reads_only_its_own_objects(repo, reads):
    run = stored_run(repo, "long", costs=(1.0,) * 40)
    qb.build(repo)
    held = set(repo.iter_oids())
    events = repo.get(run).payload()["events"]
    fork = repo.fork(run, events[-1], ref="heads/fork")
    fresh = set(repo.iter_oids()) - held
    reads.clear()
    qb.build(repo, fresh=False, clusters=False)
    assert fork in fresh and set(reads) <= fresh
    count = "SELECT COUNT(*) AS n FROM steps"
    assert sql(qi.index_path(repo.path), count)["rows"] == [{"n": 80}]


def test_an_updated_index_equals_a_rebuilt_one(repo):
    runs = [stored_run(repo, f"r{n}", costs=(1.0, 2.0)) for n in range(4)]
    qb.build(repo)
    forget(repo, "heads/r0")  # one leaves,
    stored_run(repo, "r9", costs=(3.0,))  # one arrives,
    repo.attest(runs[1], {"kind": "evaluation", "scores": {"q": 0.5}}, signer="ci")
    repo.fork(runs[2], repo.get(runs[2]).payload()["events"][0], ref="heads/f")
    qb.build(repo, fresh=False)
    updated = contents(repo)
    qb.build(repo)
    assert updated == contents(repo)
    assert len(updated["runs"]) == 5 and runs[0] not in {row[0] for row in updated["runs"]}


def test_clustering_waits_for_a_statement_that_names_it(capsys, repo, monkeypatch):
    for n in range(3):
        stored_run(repo, f"r{n}")
    calls = []
    real = qt.cluster_rows
    monkeypatch.setattr(qt, "cluster_rows", lambda *a: calls.append(1) or real(*a))
    assert tine(capsys, "query", "SELECT COUNT(*) AS n FROM runs", "--repo", "r")[0] == 0
    assert calls == []
    for _ in range(2):
        code, body = tine(capsys, "query", "SELECT COUNT(*) AS n FROM Transcript_Clusters",
                          "--repo", "r")  # fmt: skip
        assert code == 0 and body["rows"] == [{"n": 3}] and body["stale"] is False
    assert calls == [1]
    code, body = tine(capsys, "query", "index", "--repo", "r")
    assert body["counts"]["transcript_clusters"] == 3


@pytest.mark.parametrize("damage", [b"not a database", b""])
def test_a_damaged_link_cache_only_costs_reads(repo, damage):
    stored_run(repo, "a")
    qb.build(repo)
    path = _link_cache.cache_path(repo.path)
    path.write_bytes(damage)
    stored_run(repo, "b")
    for _ in range(2):
        qb.build(repo, fresh=False, clusters=False)
        assert len(contents(repo)["runs"]) == 2
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM links").fetchone()[0] == len(repo.iter_oids())
    db.close()


def test_one_damaged_blob_does_not_end_every_query(repo):
    run = stored_run(repo, "a")
    blob = repo.get(repo.get(run).payload()["events"][0]).payload()["output_blob"]
    repo._object_path(blob).write_bytes(b"damaged")
    qb.build(repo, clusters=False)
    assert len(contents(repo)["steps"]) == 1
