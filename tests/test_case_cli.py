"""0.96: ``tine safety case`` and ``tine safety threshold`` over the CLI.

Every --json output is schema-checked.
"""

from __future__ import annotations

import json

import pytest

from tests.governance_helpers import T0, document, rfc, world_fixture  # noqa: F401
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.monitor_ledger_helpers import tine

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
NOW = rfc(T0 + 3600)


def test_create_verify_continue_and_count_over_the_cli(capsys, world, tmp_path):
    doc = document(world, title="Over the CLI")
    (tmp_path / "case.json").write_bytes(json.dumps(doc).encode("utf-8"))
    code, made = tine(capsys, "safety", "case", "create", "--file", "case.json", "--key",
                      "policy.key",
                      "--at", rfc(T0 + 200), "--repo", "r", "--json")  # fmt: skip
    assert code == 0 and made["ok"], made
    case = made["record"]
    code, body = tine(
        capsys, "safety", "case", "verify", case, "--now", NOW, "--repo", "r", "--json"
    )
    assert code == 0 and body["status"] == "verified" and "safe" not in repr(body).lower()
    code, listed = tine(capsys, "safety", "case", "list", "--repo", "r", "--json")
    assert case in [r["record"] for r in listed["cases"]]
    for name in ("a1", "a2"):
        code, done = tine(capsys, "safety", "case", "continue", case, "--key", f"{name}.key",
                          "--at", NOW,
                          "--repo", "r", "--json")  # fmt: skip
        assert code == 0, done
    code, count = tine(
        capsys, "safety", "case", "decisions", case, "--now", NOW, "--repo", "r", "--json"
    )
    assert code == 0 and count["counted"] == 2 and count["ok"]
    code, refused = tine(capsys, "safety", "case", "continue", case, "--key", "a1.key", "--at", NOW,
                         "--repo", "r", "--json")  # fmt: skip
    assert code == 1 and "continue.duplicate" in json.dumps(refused)


def test_threshold_add_determine_list_and_a_crossing_over_the_cli(capsys, world):
    code, det = tine(capsys, "safety", "threshold", "determine", "ai-rnd", "--variant",
                     world["variants"][1],
                     "--lineage", "ref", "--generation", "1", "--observed", "0.75",
                     "--evidence", world["ev"], "--key", "policy.key", "--at", rfc(T0 + 500),
                     "--repo", "r", "--json")  # fmt: skip
    assert code == 0 and det["crossed"] is True, det
    code, listed = tine(capsys, "safety", "threshold", "list", "ai-rnd", "--repo", "r", "--json")
    assert len(listed["entries"]) == 1 and len(listed["determinations"]) == 2
    code, body = tine(capsys, "safety", "case", "verify", world["case"], "--now", NOW, "--repo",
                      "r",
                      "--json")  # fmt: skip
    assert code == 1 and body["status"] == "invalid" and body["clock"]["started_at"] == rfc(
        T0 + 500)  # fmt: skip
    code, added = tine(capsys, "safety", "threshold", "add", "ai-rnd", "--revision", "2",
                       "--framework",
                       "example-framework", "--version", "3.1", "--tier", "AI R&D-4", "--eval",
                       "suite", "--metric", "solve_rate", "--op", ">=", "--value", "0.4",
                       "--key", "policy.key", "--at", NOW, "--repo", "r", "--json")  # fmt: skip
    assert code == 0, added
    code, refused = tine(capsys, "safety", "threshold", "add", "x", "--revision", "1",
                         "--framework", "f",
                         "--version", "1", "--tier", "t", "--eval", "e", "--metric", "m", "--op",
                         ">", "--value", "1", "--key", "optimizer.key", "--repo", "r",
                         "--json")  # fmt: skip
    assert code == 1 and "threshold.signer" in json.dumps(refused)


def test_plain_output_names_the_status_without_assurance_words(capsys, world):
    from opentine import cli

    cli.main(["safety", "case", "verify", world["case"], "--now", NOW, "--repo", "r"])
    text = capsys.readouterr().out
    assert "verified" in text and "safe" not in text.lower()
