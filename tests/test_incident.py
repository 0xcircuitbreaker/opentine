"""0.96: ``tine incident``: signed discovered_at, deadline clocks per jurisdiction, no filing."""

from __future__ import annotations

from pathlib import Path

import pytest

from opentine import _incident, _incident_rules
from opentine import schemas as _schemas
from opentine.repository._holds import HoldError, release
from tests.incident_helpers import keys, make_repo, tine
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401 - autouse
from tests.promote_helpers import key
from tests.stop_helpers import OPT, POLICY


@pytest.fixture
def room(tmp_path: Path, monkeypatch) -> dict:
    repo = make_repo(tmp_path / "repo")
    return {"repo": repo, "path": str(tmp_path / "repo"), **keys(tmp_path)}


def _record(monkeypatch, capsys, room, found: str, *extra: str, at: str = "2027-02-01T00:00:00Z",
            ident: str = "inc-1", profiles=("sb-53",),
            cats=("critical-safety-incident",)):  # fmt: skip
    argv = [
        "incident",
        "record",
        "--id",
        ident,
        "--discovered-at",
        found,
        "--severity",
        "high",
        "--key",
        room["policy"],
        "--repo",
        room["path"],
        "--at",
        at,
        *extra,
    ]
    argv += [a for c in cats for a in ("--category", c)]
    argv += [a for p in profiles for a in ("--profile", p)]
    return tine(monkeypatch, capsys, *argv)


def _status(monkeypatch, capsys, room, at: str, ident: str = "inc-1", *extra: str):
    return tine(monkeypatch, capsys, "incident", "status", "--id", ident, "--repo", room["path"],
                "--at", at, *extra)  # fmt: skip


def _clock(doc: dict, profile: str, rule: str) -> dict:
    return next(c for c in doc["clocks"] if c["profile"] == profile and c["rule"] == rule)


def test_sb53_clocks_are_15_days_and_24_hours_from_discovery(monkeypatch, capsys, room):
    code, doc = _record(monkeypatch, capsys, room, "2026-03-01T10:00:00Z",
                        cats=("critical-safety-incident",
                              "imminent-risk-of-death-or-serious-injury"),
                        at="2026-03-01T12:00:00Z")  # fmt: skip
    assert code == 0 and doc["claim"]["revision"] == 0
    assert _schemas.validate(doc, "tine-cli-incident-1")[1] == []
    code, doc = _status(monkeypatch, capsys, room, "2026-03-02T09:00:00Z")
    assert code == 0 and doc["ok"] and doc["files_nothing"] is True
    assert _schemas.validate(doc, "tine-cli-incident-1")[1] == []
    assert doc["notice"] == "draft — not legal advice, pending counsel review"
    assert _clock(doc, "sb-53", "critical-15d")["deadline"] == "2026-03-16T10:00:00Z"
    fast = _clock(doc, "sb-53", "imminent-24h")
    assert fast["deadline"] == "2026-03-02T10:00:00Z" and fast["remaining_s"] == 3600
    code, doc = _status(monkeypatch, capsys, room, "2026-03-02T10:00:00Z", "inc-1", "--strict")
    assert code == 1 and _clock(doc, "sb-53", "imminent-24h")["status"] == "elapsed"
    assert _status(monkeypatch, capsys, room, "2026-03-02T10:00:00Z")[0] == 0  # advisory


@pytest.mark.parametrize(("found", "status", "deadline"), [
    ("2027-01-01T04:59:59Z", "not-in-effect", None),  # still 31 December in New York
    ("2027-01-01T05:00:00Z", "open", "2027-01-04T05:00:00Z"),
    ("2027-01-01T01:00:00+02:00", "not-in-effect", None),  # 2026-12-31T23:00:00Z in UTC
    ("2027-01-01T00:30:00-05:00", "open", "2027-01-04T05:30:00Z"),
])  # fmt: skip
def test_raise_rules_take_effect_at_new_york_midnight(monkeypatch, capsys, room, found, status,
                                                      deadline):  # fmt: skip
    code, rec = _record(monkeypatch, capsys, room, found, profiles=("raise",))
    assert code == 0 and rec["claim"]["discovered_at"].endswith("Z")
    _, doc = _status(monkeypatch, capsys, room, "2027-01-02T00:00:00Z")
    row = _clock(doc, "raise", "safety-72h")
    assert (row["status"], row["deadline"]) == (status, deadline)


def test_gpai_cop_timelines_follow_the_kind_of_harm():
    rules = {"gpai-cop": _incident_rules.load("gpai-cop")}
    t0 = _incident_rules.utc_ms("2026-05-01T00:00:00Z")
    cats = ["critical-infrastructure-disruption", "serious-cybersecurity-breach", "death",
            "serious-harm"]  # fmt: skip
    rows = {r["rule"]: r["deadline"] for r in _incident_rules.clocks(t0, cats, rules, t0)}
    assert rows == {"infrastructure-2d": "2026-05-03T00:00:00Z",
                    "cyber-5d": "2026-05-06T00:00:00Z", "death-10d": "2026-05-11T00:00:00Z",
                    "harm-15d": "2026-05-16T00:00:00Z"}  # fmt: skip
    assert not _incident_rules.clocks(t0, ["critical-safety-incident"], rules, t0)


def test_a_time_without_an_offset_or_in_the_future_is_refused(monkeypatch, capsys, room):
    code, _ = _record(monkeypatch, capsys, room, "2027-01-05T00:00:00")
    assert code != 0
    code, _ = _record(monkeypatch, capsys, room, "2027-03-01T00:00:00Z")  # after --at
    assert code != 0 and not _incident.held(room["repo"])


def test_moving_discovered_at_later_needs_an_amendment_and_never_lengthens_a_clock(
    monkeypatch, capsys, room
):
    _record(monkeypatch, capsys, room, "2026-03-01T10:00:00Z")
    code, doc = tine(monkeypatch, capsys, "incident", "amend", "--id", "inc-1", "--discovered-at",
                     "2026-03-10T10:00:00Z", "--reason", "logs re-read", "--key", room["policy"],
                     "--repo", room["path"], "--at", "2027-02-02T00:00:00Z")  # fmt: skip
    assert code == 0 and doc["claim"]["previous_discovered_at"] == "2026-03-01T10:00:00Z"
    _, doc = _status(monkeypatch, capsys, room, "2026-03-05T00:00:00Z")
    assert [r["discovered_at"] for r in doc["revisions"]] == [
        "2026-03-01T10:00:00Z",
        "2026-03-10T10:00:00Z",
    ]
    assert doc["clocks_from"] == "2026-03-01T10:00:00Z"  # the earliest signed value counts
    assert _clock(doc, "sb-53", "critical-15d")["deadline"] == "2026-03-16T10:00:00Z"


def test_an_amendment_to_an_earlier_time_shortens_the_clock(monkeypatch, capsys, room):
    _record(monkeypatch, capsys, room, "2026-03-10T10:00:00Z")
    tine(monkeypatch, capsys, "incident", "amend", "--id", "inc-1", "--discovered-at",
         "2026-03-01T10:00:00Z", "--reason", "found earlier", "--key", room["policy"],
         "--repo", room["path"], "--at", "2027-02-02T00:00:00Z")  # fmt: skip
    _, doc = _status(monkeypatch, capsys, room, "2026-03-05T00:00:00Z")
    assert doc["clocks_from"] == "2026-03-01T10:00:00Z" and len(doc["revisions"]) == 2


def _forge(repo, signer_seed: str, found: str, **change) -> str:
    claim = _incident.make("inc-1", found, _incident_rules.utc_ms("2027-02-01T00:00:00Z"),
                           severity="high", categories=["critical-safety-incident"],
                           summary="", evidence=[], profiles=["sb-53"])  # fmt: skip
    claim.update(change)
    from opentine._signing_pins import key_fingerprint
    from opentine.repository._attest import attest
    from opentine.repository._holds import INCIDENT, hold_row

    signer = key(signer_seed)
    fpr = key_fingerprint(signer.public_key().public_bytes_raw())
    target = repo.put_run(_run()).run_id
    oid = attest(repo, target, claim, signer=fpr, key=signer, algorithm="ed25519")
    hold_row(repo, oid, f"{INCIDENT}inc-1:{claim['revision']}")
    return oid


def _run():
    from opentine.graph import Run, StepKind
    from opentine.policies import PolicySet

    run = Run(id="forged", model_info="m", user_prompt="p", policies=PolicySet().to_dict())
    run.add_step(StepKind.done, {"text": "x"})
    return run


def test_a_second_backdated_original_breaks_the_chain_and_hides_every_clock(
    monkeypatch, capsys, room
):
    _record(monkeypatch, capsys, room, "2026-03-01T10:00:00Z")
    _forge(room["repo"], POLICY, "2026-02-20T10:00:00Z")  # a rival revision 0, same key
    code, doc = _status(monkeypatch, capsys, room, "2026-03-02T00:00:00Z")
    assert code == 4 and not doc["ok"] and doc["clocks"] == []
    assert any("revision 0: 2 signed records" in p for p in doc["problems"])


def test_an_amendment_that_rewrites_history_or_a_foreign_signer_is_refused(
    monkeypatch, capsys, room
):
    _, first = _record(monkeypatch, capsys, room, "2026-03-01T10:00:00Z")
    _forge(room["repo"], POLICY, "2026-03-05T10:00:00Z", revision=1, amends=first["record"],
           previous_discovered_at="2026-03-02T10:00:00Z", reason="hide")  # fmt: skip
    code, doc = _status(monkeypatch, capsys, room, "2026-03-02T00:00:00Z")
    assert code == 4 and any("does not amend revision 0" in p for p in doc["problems"])
    other = make_repo(Path(room["path"]).parent / "other")
    _forge(other, OPT, "2026-03-01T10:00:00Z")  # signed by the optimizer key
    assert any("not a pinned policy key" in p or "no policy key" in p
               for p in _incident.chain(other, "inc-1")[1])  # fmt: skip


def test_an_unpinned_or_optimizer_key_cannot_record(monkeypatch, capsys, room):
    for name in ("other", "opt"):
        room_key = {**room, "policy": room[name]}
        assert _record(monkeypatch, capsys, room_key, "2026-03-01T10:00:00Z")[0] != 0
    assert not _incident.held(room["repo"])


def test_evidence_must_exist_and_records_are_held_for_good(monkeypatch, capsys, room):
    code, _ = _record(monkeypatch, capsys, room, "2026-03-01T10:00:00Z", "--evidence",
                      "run:sha256:" + "0" * 64)  # fmt: skip
    assert code != 0
    evidence = room["repo"].put_run(_run()).run_id
    code, doc = _record(monkeypatch, capsys, room, "2026-03-01T10:00:00Z", "--evidence", evidence)
    assert code == 0 and doc["claim"]["evidence"] == [evidence]
    with pytest.raises(HoldError, match="never released"):
        release(room["repo"], doc["record"])


def test_missing_rules_fail_closed(monkeypatch, capsys, room, tmp_path):
    _record(monkeypatch, capsys, room, "2026-03-01T10:00:00Z")
    monkeypatch.setattr(_incident_rules, "_DIR", tmp_path / "no-rules")
    code, doc = _status(monkeypatch, capsys, room, "2026-03-02T00:00:00Z")
    assert code == 4 and doc["clocks"] == [] and any("no incident rules" in p
                                                      for p in doc["problems"])  # fmt: skip
    assert _record(monkeypatch, capsys, room, "2026-03-01T10:00:00Z", ident="inc-2")[0] != 0


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(notice="final"),
    lambda d: d.pop("notice"),
    lambda d: d["rules"][0].update(effective_from="2027-01-01T00:00:00+01:00"),
    lambda d: d["rules"][0].update(categories=["something-else"]),
    lambda d: d["rules"][0].update(hours=0),
])  # fmt: skip
def test_a_bad_rules_file_is_refused(mutate):
    data = _incident_rules.load("raise")
    mutate(data)
    with pytest.raises(_incident_rules.RulesError):
        _incident_rules.validate(data)


def test_every_rules_file_matches_its_schema_and_list_and_rules_commands(monkeypatch, capsys,
                                                                         room):  # fmt: skip
    for name in _incident_rules.available():
        assert _schemas.validate(_incident_rules.load(name), "opentine-incident-rules-1")[1] == []
    code, doc = tine(monkeypatch, capsys, "incident", "rules")
    assert code == 0 and {p["profile"] for p in doc["profiles"]} == {"sb-53", "raise", "gpai-cop"}
    _record(monkeypatch, capsys, room, "2026-03-01T10:00:00Z")
    code, doc = tine(monkeypatch, capsys, "incident", "list", "--repo", room["path"], "--at",
                     "2026-03-02T00:00:00Z")  # fmt: skip
    assert code == 0 and doc["incidents"][0]["open"] == 1
    assert _schemas.validate(doc, "tine-cli-incident-1")[1] == []
