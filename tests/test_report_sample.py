"""0.96: seeded report samples: a committed seed picks the runs, recomputable offline."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from opentine import _report_sample
from opentine import schemas as _schemas
from opentine.repo import Repo
from tests.incident_helpers import keys, make_repo, tine
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401 - autouse

RUNS = [f"run-{i:03d}" for i in range(40)]


@pytest.fixture
def room(tmp_path: Path) -> dict:
    make_repo(tmp_path / "repo")
    runs = tmp_path / "runs.txt"
    runs.write_bytes("\n".join(RUNS).encode("utf-8") + b"\n")
    return {"path": str(tmp_path / "repo"), "tmp": tmp_path, "runs": str(runs), **keys(tmp_path)}


def _commit(monkeypatch, capsys, room, signer: str = "policy", seed: str = "seed.hex"):
    return tine(monkeypatch, capsys, "safety", "compliance", "sample", "commit", "--id", "q3",
                "--size", "5",
                "--population", "every reference-loop run of Q3", "--runs", room["runs"],
                "--key", room[signer],
                "--seed-out", str(room["tmp"] / seed), "--repo", room["path"],
                "--at", "2026-07-01T00:00:00Z")  # fmt: skip


def _draw(monkeypatch, capsys, room, seed: str = "seed.hex"):
    out = room["tmp"] / "sample.json"
    code, doc = tine(monkeypatch, capsys, "safety", "compliance", "sample", "draw", "--id", "q3",
                     "--seed",
                     str(room["tmp"] / seed), "--runs", room["runs"], "--out", str(out),
                     "--repo", room["path"])  # fmt: skip
    return code, doc, out


def _verify(monkeypatch, capsys, room, doc: dict, *extra: str) -> tuple[int, dict]:
    path = room["tmp"] / "edited.json"
    path.write_bytes(json.dumps(doc).encode("utf-8"))
    return tine(monkeypatch, capsys, "safety", "compliance", "sample", "verify", str(path),
                "--repo",
                room["path"], *extra)  # fmt: skip


def test_a_committed_seed_selects_a_sample_anyone_can_recompute(monkeypatch, capsys, room):
    code, commit = _commit(monkeypatch, capsys, room)
    assert code == 0 and _schemas.validate(commit, "tine-cli-report-sample-1")[1] == []
    seed = bytes.fromhex((room["tmp"] / "seed.hex").read_bytes().decode("ascii").strip())
    assert commit["claim"]["seed_sha256"] == hashlib.sha256(seed).hexdigest()
    code, drawn, out = _draw(monkeypatch, capsys, room)
    doc = drawn["document"]
    assert code == 0 and _schemas.validate(drawn, "tine-cli-report-sample-1")[1] == []
    assert _schemas.validate(doc, "opentine-report-sample-1")[1] == []
    assert doc["notice"] == "draft — not legal advice, pending counsel review"
    assert len(doc["selected"]) == 5 and set(doc["selected"]) <= set(RUNS)
    assert doc["selected"] == _report_sample.select(seed, list(reversed(RUNS)), 5)  # order-free
    code, checked = tine(monkeypatch, capsys, "safety", "compliance", "sample", "verify", str(out),
                         "--runs", room["runs"], "--repo", room["path"])  # fmt: skip
    assert code == 0 and checked["problems"] == []


@pytest.mark.parametrize(("edit", "why"), [
    (lambda d: d.update(selected=[*d["selected"][:-1], next(r for r in RUNS
                                                           if r not in d["selected"])]),
     "selected runs are not"),
    (lambda d: d.update(seed="ab" * 32), "not the committed seed"),
    (lambda d: d.update(size=3, selected=d["selected"][:3]), "not the committed 5"),
    (lambda d: d.update(notice="final report"), "does not carry the notice"),
    (lambda d: d.pop("notice"), "not an opentine.report-sample"),
])  # fmt: skip
def test_a_cherry_picked_or_edited_sample_is_refused(monkeypatch, capsys, room, edit, why):
    _commit(monkeypatch, capsys, room)
    doc = _draw(monkeypatch, capsys, room)[1]["document"]
    edit(doc)
    code, checked = _verify(monkeypatch, capsys, room, doc)
    assert code == 4 and any(why in p for p in checked["problems"]), checked


def test_dropping_an_inconvenient_run_from_the_population_shows(monkeypatch, capsys, room):
    _commit(monkeypatch, capsys, room)
    doc = _draw(monkeypatch, capsys, room)[1]["document"]
    seed = bytes.fromhex(doc["seed"])
    smaller = [r for r in doc["population"] if r != doc["selected"][0]]
    forged = {**doc, "population": smaller,
              "population_sha256": _report_sample.population_sha256(smaller),
              "selected": _report_sample.select(seed, smaller, 5)}  # fmt: skip
    code, checked = _verify(monkeypatch, capsys, room, forged)  # the commitment fixes it
    assert code == 4 and any("commitment fixes" in p for p in checked["problems"])
    code, checked = _verify(monkeypatch, capsys, room, forged, "--runs", room["runs"])
    assert code == 4 and any("independently listed" in p for p in checked["problems"])


def test_a_seed_cannot_be_rerolled_or_committed_by_another_key(monkeypatch, capsys, room):
    assert _commit(monkeypatch, capsys, room)[0] == 0
    assert _commit(monkeypatch, capsys, room, seed="second.hex")[0] != 0  # one seed per sample
    assert not (room["tmp"] / "second.hex").exists()
    (room["tmp"] / "other.hex").write_bytes(b"00" * 32 + b"\n")
    assert _draw(monkeypatch, capsys, room, seed="other.hex")[0] != 0  # not the committed seed
    make_repo(room["tmp"] / "repo2")
    other = {**room, "path": str(room["tmp"] / "repo2")}
    for signer in ("opt", "other"):
        assert _commit(monkeypatch, capsys, other, signer, seed=f"{signer}.hex")[0] != 0
    assert _report_sample.held(Repo.open(other["path"])) == {}


def test_a_seed_file_is_never_overwritten(monkeypatch, capsys, room):
    (room["tmp"] / "seed.hex").write_bytes(b"keep\n")
    assert _commit(monkeypatch, capsys, room)[0] != 0
    assert (room["tmp"] / "seed.hex").read_bytes() == b"keep\n"
