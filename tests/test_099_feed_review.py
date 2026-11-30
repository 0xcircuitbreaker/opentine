"""0.99 review: the hub and exports never trust the local subscription cache alone."""

from __future__ import annotations

import json

import pytest

from opentine import _feed, _feed_hub, _feed_subscribe
from tests.feed_helpers import node, snapshot_bytes, verdict, write
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def _subscribe(repo, *sources):
    return _feed_subscribe.subscribe(repo.path, list(sources), witness_vkeys=[], quorum=0)


def _state_file(repo):
    [path] = sorted((repo.path / _feed_subscribe.FOLDER).glob("*.json"))
    return path


def test_an_edited_subscription_cache_cannot_put_a_verdict_into_the_hub_or_export(tmp_path):
    pub, sub = node(tmp_path, "pub"), node(tmp_path, "sub")
    stranger = verdict(pub, who="stranger", prompt="forged")
    _feed.publish(pub, [stranger], listed=True)
    result = _subscribe(sub, write(tmp_path / "f.json", snapshot_bytes(pub)))
    assert result["sources"][0]["verdicts"][0]["status"] == "rejected"
    path = _state_file(sub)
    state = json.loads(path.read_bytes())
    for row in state["verdicts"]:
        row.update(status="federated", code="", detail="")
    path.write_bytes(json.dumps(state).encode("utf-8"))
    assert _feed_hub.index(sub.path)["feeds"] == []
    assert _feed_hub.export(sub.path, "eee")["results"] == []


def test_a_cache_written_from_nothing_lists_nothing(tmp_path):
    sub = node(tmp_path, "sub")
    folder = sub.path / _feed_subscribe.FOLDER
    folder.mkdir(parents=True)
    fake = {
        "origin": "opentine.feed/0000000000000000",
        "vkey": "x",
        "size": 1,
        "root": "",
        "checkpoint": "",
        "listed": True,
        "witnesses": ["w"],
        "verdicts": [
            {
                "verdict": "attestation:sha256:" + "0" * 64,
                "status": "federated",
                "signer": "s",
                "target": "t",
                "claim": {"score": "1.0"},
            }
        ],
    }
    (folder / ("0" * 64 + ".json")).write_bytes(json.dumps(fake).encode("utf-8"))
    assert _feed_hub.index(sub.path)["feeds"] == []
    assert _feed_hub.export(sub.path, "hf-eval-results")["results"] == []


def test_exports_leave_out_feeds_that_did_not_opt_in(tmp_path):
    pub, sub = node(tmp_path, "pub"), node(tmp_path, "sub")
    _feed.publish(pub, [verdict(pub, prompt="private")])
    assert _subscribe(sub, write(tmp_path / "f.json", snapshot_bytes(pub)))["ok"]
    assert _feed_hub.export(sub.path, "eee")["results"] == []
