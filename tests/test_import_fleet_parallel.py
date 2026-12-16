"""Fleet imports publish the root whole (SEC-1): racing importers all land."""

from __future__ import annotations

from opentine import _import_fleet
from opentine._import_fleet import record_fleet
from opentine._import_write import record
from opentine.repository import Repo
from opentine.repository._reflog import read_reflog
from opentine.trace import TraceEvent
from opentine.trace.recorder import Recorder


def _events(tag: str) -> list[TraceEvent]:
    return [
        TraceEvent(
            "model",
            float(index),
            f"trace-{tag}",
            f"span-{index}",
            parent_span_id=f"span-{index - 1}" if index else None,
            inputs={"tag": tag, "input": index},
            outputs={"output": index},
        )
        for index in range(3)
    ]


def test_a_rival_import_mid_fleet_does_not_break_the_fleet(tmp_path, monkeypatch):
    Repo.init(tmp_path)
    repo = Repo.open(tmp_path)
    rival: list[str] = []

    class Racing:
        @staticmethod
        def start(*args, **kwargs):
            recorder = Recorder.start(*args, **kwargs)
            if not rival:  # another importer lands on the ref while the root records
                rival.append(record(repo, _events("rival"), "heads/main", None))
            return recorder

        resume = staticmethod(Recorder.resume)

    monkeypatch.setattr(_import_fleet, "Recorder", Racing)
    manifest = record_fleet(repo, _events("fleet"), "heads/main", None, "")
    rows = read_reflog(repo.path, "heads/main")
    assert sorted(row["new"] for row in rows) == sorted([rival[0], manifest["root"]])
    assert repo.read_ref("heads/main") == manifest["root"]


def test_the_fleet_root_reaches_the_ref_only_as_a_finished_run(tmp_path):
    Repo.init(tmp_path)
    repo = Repo.open(tmp_path)
    manifest = record_fleet(repo, _events("fleet"), "heads/main", None, "")
    rows = read_reflog(repo.path, "heads/main")
    assert [row["new"] for row in rows] == [manifest["root"]]
    payload = repo.get(manifest["root"]).payload()
    assert payload["status"] == "completed"
    assert len(payload["events"]) == 3
