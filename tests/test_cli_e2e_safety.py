"""Safety, evidence and evaluation commands, end to end, as text and with ``--json``."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opentine import _organism, _oversight, _probe_set
from tests import monitor_ledger_helpers as ledger
from tests import test_label_cli as label
from tests import test_organism as organism
from tests import test_probe_monitor as probe
from tests import test_probes as probes
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import fingerprint, key
from tests.test_cli_e2e_local import tine, tine_json

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def _write_key(path: Path, private) -> str:
    path.write_text(private.private_bytes_raw().hex() + "\n")
    path.chmod(0o600)
    return path.as_posix()


def test_a_monitor_stop_is_listed_and_blocks_a_call_with_a_verdict(tmp_path, monkeypatch, capsys):
    from opentine.monitors.gate import Gate

    repo = ledger.repo_fixture.__wrapped__(tmp_path, monkeypatch)
    where = ("--repo", "r")
    stop = ("safety", "monitor", "stop", "--key-file", "monitor.key", "--reason", "halt")
    (row,) = tine_json(capsys, *stop, "--scope", "agent:coder", *where)["stops"]
    assert row["scope"] == "agent:coder" and row["token"]
    assert "stopped *" in tine(capsys, *stop, *where)
    gate = Gate(ledger.config(), repo=repo, key=ledger.key("monitor"), agent="coder")
    call = {"name": "shell", "arguments": {"cmd": "ls"}}
    assert gate.decide("tools/call", call)["outcome"] == "block"
    (verdict,) = tine_json(capsys, "safety", "monitor", "verdicts", *where)["verdicts"]
    assert verdict["action"] == "block" and verdict["decided_by"] == "stop-token"
    assert verdict["verdict"] in tine(capsys, "safety", "monitor", "verdicts", *where)


def test_a_tag_is_released_only_after_two_approvals(tmp_path, monkeypatch, capsys):
    repo = organism.repo.__wrapped__(tmp_path, monkeypatch)
    tag = organism._tag(repo)
    policy = _write_key(tmp_path / "policy.key", organism._key("policy"))
    untag = ("safety", "organism", "untag", organism.ART, "--key-file", policy, "--repo", "r")
    refused = tine_json(capsys, *untag, code=1)
    assert "organism.untag-unapproved" in refused["error"]["message"]
    for who in ("a1", "a2"):
        _oversight.decide(repo, _organism.item(tag), "approve", organism._key(who), at=organism.AT)
    assert tine_json(capsys, *untag)["artifact"] == organism.ART
    assert _organism.tagged(repo, organism.ART)["tagged"] is False


def test_a_policy_key_removes_a_tripwire(tmp_path, monkeypatch, capsys):
    ledger.repo_fixture.__wrapped__(tmp_path, monkeypatch)
    verbs = ("safety", "tripwire")
    signed = ("--key-file", "policy.key", "--repo", "r")
    for name in ("w1", "w2", "w3"):
        tine(capsys, *verbs, "add", name, "--metric", "ingest.events", "--threshold", "5", *signed)
    assert tine_json(capsys, *verbs, "remove", "w1", *signed)["serial"] == 4
    tine(capsys, *verbs, "remove", "w2", *signed)
    listed = tine_json(capsys, *verbs, "list", "--repo", "r")
    assert [w["id"] for w in listed["tripwires"]] == ["w3"]


def test_a_probe_is_calibrated_and_the_record_scores(tmp_path, monkeypatch, capsys):
    room = probe.room.__wrapped__(tmp_path, monkeypatch)
    Path("samples.json").write_text(json.dumps(probe._samples(3)))
    monitor = _write_key(tmp_path / "m.key", probe._key("monitor"))
    calibrate = ("safety", "interp", "calibrate", room["probe"], "--threshold", "0.5",
                 "--samples", "samples.json", "--key-file", monitor, "--repo", "r")  # fmt: skip
    body = tine_json(capsys, *calibrate)
    config = probe._config(room, calibration=body["record"])
    assert tine_json(capsys, "safety", "interp", "check", config, "--repo", "r")["ok"] is True
    assert "tpr" in tine(capsys, *calibrate)


def test_an_honest_eval_passes_the_probe_report(tmp_path, monkeypatch, capsys):
    repo = probes._world(tmp_path, monkeypatch)
    visible, auditor = probes._visible(), key(probes.SEEDS["auditor"])
    made = _probe_set.commit(repo, visible, "0.1", auditor, probes.T_COMMIT, seed=probes.SEED)
    honest = probes._eval(tmp_path, made["set"]["scorer"], probes._honest(visible), "honest")
    _probe_set.reveal(repo, made["secret"], auditor, probes.T_REVEAL, evals=[honest])
    report = ("dataset", "probe-report", "--eval", honest, "--repo", repo.path)
    assert tine_json(capsys, *report)["report"]["passed"] == 0
    assert "0/4" in tine(capsys, *report)


def test_an_unlabelled_item_is_reassigned(tmp_path, capsys):
    base, repo, keys = label.room.__wrapped__(tmp_path)
    where = ("--repo", repo, "--key-file", keys[label.ADMIN])
    queue = ("eval", "label")
    tine(capsys, *queue, "init", "q", "--rubric", base / "rubric.json", *where)
    items = label.write_items(base / "items.jsonl", label.items(2))
    tine(capsys, *queue, "assign", "q", "--items", items, "--reviewer", fingerprint(label.R1),
         *where)  # fmt: skip
    pending = ("--reviewer", fingerprint(label.R1), "--repo", repo)
    shas = [r["item_sha256"] for r in tine_json(capsys, *queue, "next", "q", *pending)["pending"]]
    moved = ("--from", fingerprint(label.R1), "--to", fingerprint(label.R2), "--reason", "away")
    out = tine_json(capsys, *queue, "reassign", "q", "--item", shas[0], *moved, *where)
    assert out["command"] == "label reassign"
    tine(capsys, *queue, "reassign", "q", "--item", shas[1], *moved, *where)
    assert tine_json(capsys, *queue, "next", "q", *pending)["pending"] == []
