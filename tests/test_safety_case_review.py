"""0.96 review: holes an operator wanting fewer deadlines or a friendlier sample could use."""

from __future__ import annotations

from pathlib import Path

import pytest

from opentine import _incident, _incident_rules, _report_sample
from opentine.repo import Repo
from tests.incident_helpers import keys, make_repo, tine
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401 - autouse
from tests.promote_helpers import key
from tests.stop_helpers import POLICY

MS = _incident_rules.utc_ms


@pytest.fixture
def room(tmp_path: Path) -> dict:
    make_repo(tmp_path / "repo")
    return {"path": str(tmp_path / "repo"), "tmp": tmp_path, **keys(tmp_path)}


def _first(room) -> tuple[Repo, str, dict]:
    repo = Repo.open(room["path"])
    claim = _incident.make("inc-9", "2027-03-01T00:00:00Z", MS("2027-03-01T01:00:00Z"),
                           severity="high", categories=["critical-safety-incident"],
                           summary="", evidence=[], profiles=["raise", "sb-53"])  # fmt: skip
    return repo, _incident.record(repo, claim, key(POLICY)), claim


@pytest.mark.parametrize("change", ["profiles", "categories"])
def test_an_amendment_cannot_drop_a_clock_by_dropping_a_profile_or_category(room, change):
    repo, oid, first = _first(room)
    kept = {"profiles": ["sb-53"], "categories": ["critical-safety-incident"]}
    if change == "categories":
        kept = {"profiles": first["profiles"], "categories": ["serious-harm"]}
    claim = _incident.make("inc-9", first["discovered_at"], MS("2027-03-02T00:00:00Z"),
                           severity="low", summary="", evidence=[], previous=first, amends=oid,
                           reason="reclassified", **kept)  # fmt: skip
    _incident.record(repo, claim, key(POLICY))
    body = _incident.status(repo, "inc-9", MS("2027-03-02T00:00:00Z"))
    assert body["ok"]
    rules = {(c["profile"], c["rule"]) for c in body["clocks"]}
    assert {("raise", "safety-72h"), ("sb-53", "critical-15d")} <= rules


@pytest.mark.parametrize(
    ("profile", "rule", "local_midnight"),
    [
        ("raise", "safety-72h", "2027-01-01T05:00:00Z"),  # New York, EST (UTC-5)
        ("sb-53", "critical-15d", "2026-01-01T08:00:00Z"),  # California, PST (UTC-8)
    ],
)
def test_an_effective_date_is_local_midnight_in_the_jurisdiction(profile, rule, local_midnight):
    data = {profile: _incident_rules.load(profile)}
    cats = ["critical-safety-incident"]
    before = MS(local_midnight) - 3_600_000  # still the previous day where the law applies
    row = next(r for r in _incident_rules.clocks(before, cats, data, before) if r["rule"] == rule)
    assert row["status"] == "not-in-effect"
    row = next(r for r in _incident_rules.clocks(MS(local_midnight), cats, data, 0)
               if r["rule"] == rule)  # fmt: skip
    assert row["status"] != "not-in-effect"


def test_a_gpai_cop_rule_is_in_effect_from_brussels_midnight():
    data = {"gpai-cop": _incident_rules.load("gpai-cop")}
    found = MS("2025-08-01T23:00:00Z")  # 01:00 on 2 August in Brussels (CEST, UTC+2)
    rows = _incident_rules.clocks(found, ["death"], data, found)
    assert [r["status"] for r in rows] == ["open"]


def test_the_population_is_fixed_by_the_commitment_not_chosen_after_seeing_the_seed(
    monkeypatch, capsys, room
):
    runs = [f"run-{i:02d}" for i in range(30)]
    listing = room["tmp"] / "runs.txt"
    listing.write_bytes("\n".join(runs).encode("utf-8") + b"\n")
    seed_file = room["tmp"] / "seed.hex"
    code, _ = tine(monkeypatch, capsys, "safety", "compliance", "sample", "commit", "--id", "q4",
                   "--size",
                   "3", "--population", "Q4 runs", "--runs", str(listing), "--key",
                   room["policy"], "--seed-out", str(seed_file), "--repo", room["path"],
                   "--at", "2026-10-01T00:00:00Z")  # fmt: skip
    assert code == 0
    seed = bytes.fromhex(seed_file.read_bytes().decode("ascii").strip())
    unwanted = _report_sample.select(seed, runs, 3)[0]
    trimmed = [r for r in runs if r != unwanted]  # knowing the seed, drop a run it would pick
    repo = Repo.open(room["path"])
    with pytest.raises(ValueError, match="population"):
        _report_sample.draw(repo, "q4", seed, trimmed)
    doc = _report_sample.draw(repo, "q4", seed, runs)
    assert _report_sample.verify(repo, doc) == []
    forged = dict(doc, population=trimmed,
                  population_sha256=_report_sample.population_sha256(trimmed),
                  selected=_report_sample.select(seed, trimmed, 3))  # fmt: skip
    assert any("population" in p for p in _report_sample.verify(repo, forged))
