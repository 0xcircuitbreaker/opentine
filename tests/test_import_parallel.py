"""Parallel imports onto one ref (SEC-1): every importer wins, no partial tips."""

from __future__ import annotations

import multiprocessing

from opentine._import_write import record
from opentine.repository import Repo
from opentine.repository._reflog import read_reflog
from opentine.trace import TraceEvent

WORKERS = 16


def _events(worker: int) -> list[TraceEvent]:
    return [
        TraceEvent(
            "model",
            float(index),
            f"trace-{worker}",
            f"span-{index}",
            parent_span_id=f"span-{index - 1}" if index else None,
            inputs={"worker": worker, "input": index},
            outputs={"output": index},
        )
        for index in range(3)
    ]


def _import(root: str, worker: int, start, results) -> None:
    repo = Repo.open(root)
    start.wait()
    results.put((worker, record(repo, _events(worker), "heads/main", None)))


def test_sixteen_parallel_imports_all_land_whole_runs(tmp_path):
    root = tmp_path / "repo"
    Repo.init(root)
    context = multiprocessing.get_context("spawn")
    start, results = context.Barrier(WORKERS), context.Queue()
    workers = [
        context.Process(target=_import, args=(str(root), n, start, results)) for n in range(WORKERS)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(300)
    assert [worker.exitcode for worker in workers] == [0] * WORKERS
    runs = dict(results.get(timeout=30) for _ in workers)
    assert sorted(runs) == list(range(WORKERS))

    repo = Repo.open(root)
    rows = read_reflog(repo.path, "heads/main")
    # One row per import, each pointing at a finished run: no partial tips.
    assert sorted(row["new"] for row in rows) == sorted(runs.values())
    for row in rows:
        payload = repo.get(row["new"]).payload()
        assert payload["status"] == "completed"
        assert len(payload["events"]) == 3
    assert repo.read_ref("heads/main") in runs.values()
    assert repo.fsck().ok
