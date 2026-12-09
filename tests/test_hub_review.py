"""0.99 review: holes found by attacking the hub index and the score exports."""

from __future__ import annotations

import json

import pytest

from opentine import _hub_index
from tests.exports_helpers import an_eval, tine, world
from tests.hub_helpers import KEYS, a_run, build_index, fpr, hub, list_run, node, write_feed
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import RUN_A

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def _relist(repo, item, at):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from opentine import _hub_records as hr

    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(KEYS["pub"]))
    claim = {"convention": hr.LISTING, "kind": "run", "item": item,
             "digest": "sha256:" + item.rsplit(":", 1)[1], "title": "Parser fix again",
             "tags": [], "visibility": "public"}  # fmt: skip
    return hr.record(repo, claim, key, at)


def test_a_moderator_delist_covers_a_relisting_of_the_same_item(tmp_path, monkeypatch, capsys):
    """Replay adversary: re-signing a delisted item under a new time must not bring it back."""
    monkeypatch.chdir(tmp_path)
    a = node(tmp_path, "a")
    item = a_run(a)
    _code, first = list_run(capsys, a, item)
    code, body = hub(capsys, "delist", first["digest"], "--reason", "abuse", "--key", "mod.key",
                     "--repo", "a")  # fmt: skip
    assert code == 0, body
    _relist(a, item, "2026-11-30T00:00:00Z")
    code, body = build_index(capsys, a, out=tmp_path / "i.json")
    assert code == 0 and body["entries"] == 0, body


def test_a_missing_feed_does_not_block_the_index(tmp_path, monkeypatch, capsys):
    """Offline-node adversary: a feed that is not there is counted, never fatal."""
    monkeypatch.chdir(tmp_path)
    a = node(tmp_path, "a")
    list_run(capsys, a, a_run(a))
    feed = write_feed(capsys, a, tmp_path / "f.json")
    code, body = build_index(capsys, a, feed, tmp_path / "offline.json", out=tmp_path / "i.json")
    assert code == 0 and body["entries"] == 1 and body["unreadable_feeds"] == 1, body


def test_a_canonical_index_with_bad_entries_is_refused(tmp_path, monkeypatch, capsys):
    """Injection adversary: a canonical index whose entries are not entries."""
    from opentine.kernel import canonical_json

    monkeypatch.chdir(tmp_path)
    for entries in ([1], [{"kind": "run"}], [{"title": 5}]):
        doc = {"delisted": [], "entries": entries, "index": _hub_index.INDEX}
        (tmp_path / "x.json").write_bytes(canonical_json(doc) + b"\n")
        code, body = hub(capsys, "search", "x", "--index", "x.json")
        assert code == 1 and body["reason"] == "hub.bad-index", body


def test_a_listing_whose_digest_is_not_its_item_is_malformed():
    from opentine import _hub_records as hr

    claim = {"convention": hr.LISTING, "kind": "run", "item": "run:sha256:" + "a" * 64,
             "digest": "sha256:" + "b" * 64, "title": "T", "tags": [],
             "visibility": "public"}  # fmt: skip
    assert hr.well_formed(claim) is not None
    assert hr.well_formed({**claim, "digest": "sha256:" + "a" * 64}) is None


@pytest.mark.parametrize("value", ["sNaN", "NaN", "Infinity"])
def test_a_non_number_claim_is_refused_not_a_crash(tmp_path, monkeypatch, capsys, value):
    world(tmp_path, monkeypatch)
    an_eval(tmp_path / "ev", RUN_A, passing=lambda i: True)
    code, out, _err = tine(capsys, "exports", "eee", "--model", "m", "--repo", "r", "--eval",
                           "ev")  # fmt: skip
    ident = json.loads(out)["evaluation_results"][0]["verifiable_bundle"]["bundle"]
    code, out, _err = tine(capsys, "exports", "eee", "--model", "m", "--repo", "r", "--eval",
                           "ev", "--claim", f"{ident}={value}", "--json")  # fmt: skip
    assert code == 1 and json.loads(out)["reason"] == "export.unsupported-score", out


def test_the_publisher_role_is_never_an_optimizer_key(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    a = node(tmp_path, "a", publishers=("pub", "optimizer"))
    code, body = list_run(capsys, a, a_run(a), "optimizer")
    assert code == 1 and body["reason"] == "hub.untrusted", body
    assert fpr("optimizer") not in _hub_index.trust(a.path)[0]
