"""0.96: the GPAI CoP S&S, ISO/IEC 42001 and NIST AI 600-1 profiles and their notice."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opentine import _compliance, _compliance_facts
from opentine import schemas as _schemas

ROOT = Path(__file__).resolve().parents[1]
NEW = ("gpai-cop-ss", "iso-42001", "nist-ai-600-1")
NOTICE = "draft — not legal advice, pending counsel review"
CAVEAT = "up to 16 root-bound tokens; not a hash-tree renewal; does not survive a SHA-256 break."


@pytest.mark.parametrize("name", NEW)
def test_each_new_profile_is_valid_and_carries_the_notice_and_caveat(name):
    path = ROOT / "docs" / "compliance" / f"{name}.yaml"
    text = path.read_text("utf-8")
    profile = _compliance.parse(text, path.name)
    assert profile["notice"] == NOTICE and profile["counsel_review"] == "outstanding"
    assert CAVEAT in text and "mapping aid, not legal compliance" in text
    assert _schemas.validate(profile, "opentine-compliance-profile-1")[1] == []
    used = {f for r in profile["requirements"] for f in r["evidence"]}
    assert {"incident.records", "report.sample"} & used


@pytest.mark.parametrize("name", sorted(_compliance.available()))
def test_every_report_of_every_profile_carries_the_notice(name):
    facts = {f: {"status": "evidenced", "detail": "fixture"} for f in _compliance_facts.FACTS}
    report = _compliance.evaluate(_compliance.load(name), facts)
    assert report["notice"] == NOTICE and report["counsel_review"] == "outstanding"
    assert "safe" not in json.dumps(report["summary"]).lower()  # a green report is not "safe"


@pytest.mark.parametrize("name", NEW)
def test_a_profile_with_the_notice_removed_or_changed_is_refused(name):
    data = _compliance.load(name)
    for bad in ({**data, "notice": "reviewed and compliant"},
                {k: v for k, v in data.items() if k != "notice"}):  # fmt: skip
        with pytest.raises(_compliance.ProfileError):
            _compliance.validate(bad)


def test_governance_facts_are_missing_without_a_repository():
    facts = _compliance_facts.repo_facts(None, None)
    assert facts["incident.records"]["status"] == "missing"
    assert facts["report.sample"]["status"] == "missing"


def test_deferred_standard_and_unconfirmed_dates_are_stated():
    readme = (ROOT / "docs" / "compliance" / "README.md").read_text("utf-8")
    assert "ISO/IEC 24970" in readme and "deferred" in readme
    assert "iso-24970" not in _compliance.available()
    eu = (ROOT / "docs" / "compliance" / "eu-ai-act.yaml").read_text("utf-8")
    assert "unconfirmed" in eu and "unconfirmed" in readme
