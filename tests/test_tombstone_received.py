"""A tombstone that came from elsewhere is a claim until its signature is checked."""

from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _bundle, _tombstone
from opentine.commands.errors import VERIFICATION_FAILED
from opentine.repository import Repo, _tombstones
from opentine.repository._pack_fit import fitted_pack
from opentine.repository._purge import purge
from tests import test_tombstones as shared
from tests.test_tombstones import KEY, _remote, _tine, _tomb

store = shared.store  # the fixture: a run whose text blob can be purged


def _received(repo, tmp_path, record) -> Repo:
    purge(repo, record)
    target = Repo.init(tmp_path / "t")
    _bundle.unbundle(target, _bundle.create(repo, ["heads/main"]), "origin")
    return target


def _verify(capsys, repo, *argv):
    code, out = _tine(capsys, "repo", "storage", "purge", "verify", *argv, "--repo",
                      str(repo.path), "--json")  # fmt: skip
    return code, json.loads(out)


@pytest.fixture
def keys(tmp_path):
    good, bad = tmp_path / "good", tmp_path / "bad"
    good.write_text(KEY.decode(), encoding="utf-8")
    bad.write_text("cd" * 32, encoding="utf-8")
    return str(good), str(bad)


def test_fsck_shows_a_received_tombstone_until_purge_verify_accepts_it(
    store, tmp_path, capsys, keys
):
    repo, _run, blob = store
    target = _received(repo, tmp_path, _tomb(blob))
    assert repo.fsck().tombstones_unverified == ()  # this repository's own purge
    checked = target.fsck()
    assert checked.ok and checked.tombstones_unverified == (blob,)
    code, out = _tine(capsys, "repo", "storage", "fsck", "--repo", str(target.path))
    assert code == 0 and json.loads(out)["tombstones_unverified"] == [blob]
    for argv, state in (((), "unchecked"), (("--key-file", keys[1]), "failed")):
        code, body = _verify(capsys, target, *argv)
        assert code == VERIFICATION_FAILED and not body["ok"]
        assert [row["state"] for row in body["tombstones"]] == [state]
        assert target.fsck().tombstones_unverified == (blob,)
    code, body = _verify(capsys, target, "--key-file", keys[0])
    assert code == 0 and body["ok"] and body["unverified"] == []
    assert target.fsck().tombstones_unverified == ()
    assert _verify(capsys, target)[1]["tombstones"] == []  # nothing is left to check


def test_an_embedded_key_does_not_verify_a_received_tombstone(store, tmp_path, capsys):
    repo, _run, blob = store
    key = Ed25519PrivateKey.generate()
    record = _tombstone.build(blob, "forged by whoever sent it", "mallory")
    target = _received(repo, tmp_path, _tombstone.sign(record, key, algorithm="ed25519"))
    code, body = _verify(capsys, target)
    assert code == VERIFICATION_FAILED
    assert [row["state"] for row in body["tombstones"]] == ["verified-tofu"]
    assert target.fsck().tombstones_unverified == (blob,)
    pub = tmp_path / "k.pub"
    pub.write_text(key.public_key().public_bytes_raw().hex(), encoding="utf-8")
    code, body = _verify(capsys, target, blob, "--pubkey", str(pub))
    assert code == 0 and body["verified"] == [blob]


def test_a_fetched_tombstone_is_unverified_too(store, tmp_path, monkeypatch):
    from opentine.repository import client

    repo, _run, blob = store
    purge(repo, _tomb(blob))
    _remote(tmp_path, monkeypatch)
    client.push(repo, "https://remote", tenant="acme", token="t")
    local = Repo.init(tmp_path / "local")
    client.fetch(local, "https://remote", tenant="acme", token="t")
    assert local.fsck().tombstones_unverified == (blob,)


def test_a_purge_here_replaces_a_received_tombstone(store, tmp_path):
    repo, _run, blob = store
    data = repo.get(blob).body
    target = _received(repo, tmp_path, _tomb(blob, "not ours"))
    target.put("blob", data)  # the content came back later
    assert target.has(blob)
    purge(target, _tomb(blob, "ours"))
    assert _tombstones.read(target, blob)["reason"] == "ours"
    assert target.fsck().tombstones_unverified == ()


def test_purge_list_says_which_records_were_received(store, tmp_path, capsys):
    repo, _run, blob = store
    target = _received(repo, tmp_path, _tomb(blob))
    argv = ("repo", "storage", "purge", "--list", "--repo")
    code, out = _tine(capsys, *argv, str(target.path), "--json")
    assert code == 0 and json.loads(out)["unverified"] == [blob]
    assert "received, not verified" in _tine(capsys, *argv, str(target.path))[1]


def test_a_received_tombstone_is_not_passed_on_until_it_is_verified(store, tmp_path, monkeypatch):
    """A forged tombstone carried by an honest push would strip the blob from later pushes."""
    from opentine.repository import client

    repo, run, blob = store
    bob = Repo.init(tmp_path / "bob")
    bob.import_pack(fitted_pack(repo, [run], [])[0])
    bob.update_ref("heads/main", run, expected_old=None)
    victim = _received(repo, tmp_path, _tomb(blob, "forged"))
    victim.update_ref("heads/main", run, expected_old=None)
    assert _bundle.verify(_bundle.create(victim, ["heads/main"])).tombstones == []
    service, _http = _remote(tmp_path, monkeypatch)
    at = {"tenant": "acme", "token": "t"}
    with pytest.raises(ValueError, match="purge verify"):
        client.push(victim, "https://remote", **at)
    assert not service.objects.tombstoned("acme", blob)
    client.push(bob, "https://remote", ref="heads/main", remote_ref="heads/bob", **at)
    client.push(victim, "https://remote", **at)  # the remote has the blob now
    carol = Repo.init(tmp_path / "carol")
    client.fetch(carol, "https://remote", ref="heads/bob", **at)
    assert carol.has(blob) and carol.fsck().content_unavailable == ()


def test_a_verified_tombstone_is_passed_on(store, tmp_path, monkeypatch, capsys, keys):
    from opentine.repository import client

    repo, run, blob = store
    middle = _received(repo, tmp_path, _tomb(blob))
    middle.update_ref("heads/main", run, expected_old=None)
    assert _verify(capsys, middle, "--key-file", keys[0])[0] == 0
    service, _http = _remote(tmp_path, monkeypatch)
    client.push(middle, "https://remote", tenant="acme", token="t")
    assert service.objects.tombstoned("acme", blob)
    carried = _bundle.verify(_bundle.create(middle, ["heads/main"])).tombstones
    assert [record["oid"] for record in carried] == [blob]
