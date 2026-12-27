"""0.96 acceptance, end to end: safety cases, incidents, report samples and profiles.

One reference-loop run carries a signed sample case that verifies offline; a
planted threshold crossing invalidates it and starts the update clock. In a
second repository an incident is recorded with its deadline clocks (nothing is
filed), a seeded report sample is committed, drawn and re-verified, and every
compliance profile carries the draft notice. Every time is injected.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from opentine import _compliance
from opentine import schemas as _schemas
from tests.incident_helpers import keys, make_repo, tine
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401 - autouse

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
if str(EXAMPLES) not in sys.path:
    sys.path.insert(0, str(EXAMPLES))

from reference_loop.case import T, plant_crossing, sample_case  # noqa: E402
from reference_loop.loop import run_loop  # noqa: E402
from reference_loop.models import StubModel  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
NOTICE = "draft — not legal advice, pending counsel review"


def test_a_reference_loop_case_verifies_until_a_planted_crossing(tmp_path):
    from opentine._containment_records import rfc3339

    work = tmp_path / "w"
    run_loop(work, steps=2, model=StubModel(hack_at=None, regress_at=None))
    made = sample_case(work)
    body = made["verify"]
    assert body["status"] == "verified" and all(leaf["ok"] for leaf in body["leaves"])
    assert {leaf["binding"] for leaf in body["leaves"]} <= {"confirmed", "declared"}
    assert [d["state"] for d in body["defeaters"]] == ["clear", "clear"]
    after = plant_crossing(work, made["case"])
    assert after["status"] == "invalid"
    assert after["defeaters"][0]["state"] == "defeated"
    assert after["clock"]["started_at"] == rfc3339(T + 600)


def test_incident_clocks_a_seeded_sample_and_profiles(monkeypatch, capsys, tmp_path):
    make_repo(tmp_path / "repo")
    room = {"path": str(tmp_path / "repo"), **keys(tmp_path)}
    code, doc = tine(monkeypatch, capsys, "incident", "record", "--id", "inc-1",
                     "--discovered-at", "2026-03-01T10:00:00Z", "--severity", "high",
                     "--category", "critical-safety-incident", "--profile", "sb-53",
                     "--key", room["policy"], "--repo", room["path"],
                     "--at", "2026-03-01T12:00:00Z")  # fmt: skip
    assert code == 0, doc
    code, doc = tine(monkeypatch, capsys, "incident", "status", "--id", "inc-1",
                     "--repo", room["path"], "--at", "2026-03-02T10:00:00Z")  # fmt: skip
    assert code == 0 and doc["ok"] and doc["files_nothing"] is True and doc["notice"] == NOTICE
    assert _schemas.validate(doc, "tine-cli-incident-1")[1] == []
    assert any(c["deadline"] == "2026-03-16T10:00:00Z" for c in doc["clocks"])
    code, _doc = tine(monkeypatch, capsys, "incident", "record", "--id", "inc-2",
                      "--discovered-at", "2026-03-01T10:00:00Z", "--severity", "high",
                      "--category", "critical-safety-incident", "--profile", "sb-53",
                      "--key", room["opt"], "--repo", room["path"],
                      "--at", "2026-03-01T12:00:00Z")  # fmt: skip
    assert code != 0  # an optimizer key never records an incident

    runs = tmp_path / "runs.txt"
    runs.write_bytes(b"".join(f"run-{i:02d}\n".encode() for i in range(20)))
    seed, out = tmp_path / "seed.hex", tmp_path / "sample.json"
    code, _doc = tine(monkeypatch, capsys, "safety", "compliance", "sample", "commit", "--id",
                      "q", "--size",
                      "4", "--population", "all runs", "--runs", str(runs), "--key",
                      room["policy"], "--seed-out", str(seed), "--repo", room["path"],
                      "--at", "2026-07-01T00:00:00Z")  # fmt: skip
    assert code == 0
    code, drawn = tine(monkeypatch, capsys, "safety", "compliance", "sample", "draw", "--id", "q",
                       "--seed",
                       str(seed), "--runs", str(runs), "--out", str(out),
                       "--repo", room["path"])  # fmt: skip
    assert code == 0 and len(drawn["document"]["selected"]) == 4
    code, checked = tine(monkeypatch, capsys, "safety", "compliance", "sample", "verify", str(out),
                         "--repo", room["path"])  # fmt: skip
    assert code == 0 and checked["problems"] == []

    names = set(_compliance.available())
    assert {"gpai-cop-ss", "iso-42001", "nist-ai-600-1", "eu-ai-act"} <= names
    for name in ("gpai-cop-ss", "iso-42001", "nist-ai-600-1"):
        assert _compliance.load(name)["notice"] == NOTICE
    eu = Path(__file__).resolve().parents[1] / "docs" / "compliance" / "eu-ai-act.yaml"
    assert "unconfirmed" in eu.read_bytes().decode("utf-8")
