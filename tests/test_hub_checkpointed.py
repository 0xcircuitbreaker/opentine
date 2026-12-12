"""CLI layout batch 2: ``tine hub`` reads checkpointed feeds and never forgets a delisting."""

from __future__ import annotations

import json

import pytest

from opentine import _feed, _hub_feeds
from opentine._signing_pins import key_fingerprint
from opentine.repository._tlog_note import parse_vkey
from tests.feed_helpers import snapshot_bytes
from tests.hub_helpers import a_run, build_index, fpr, hub, list_run, node, write_feed
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def _delist(capsys, repo, digest):
    code, body = hub(capsys, "delist", digest, "--reason", "abuse", "--key", "mod.key",
                     "--repo", str(repo.path.parent))  # fmt: skip
    assert code == 0, body
    return body


def _entries(path):
    return json.loads(path.read_bytes())["entries"]


def test_a_feed_that_omits_a_delisting_cannot_bring_the_listing_back(tmp_path, monkeypatch,
                                                                     capsys):  # fmt: skip
    """The delist-replay gap: a later copy of a feed simply leaves the delisting out."""
    monkeypatch.chdir(tmp_path)
    a = node(tmp_path, "a")
    _code, listed = list_run(capsys, a, a_run(a))
    _delist(capsys, a, listed["digest"])
    full = write_feed(capsys, a, tmp_path / "full.json")
    payloads = json.loads(full.read_bytes())["entries"]
    kept = [p for p in payloads if p["claim"]["convention"] != "opentine.hub.delist"]
    assert len(kept) == len(payloads) - 1
    (tmp_path / "omits.json").write_bytes(json.dumps({"entries": kept}).encode())
    reader = node(tmp_path, "reader")
    code, body = build_index(capsys, reader, full, out=tmp_path / "one.json")
    assert code == 0 and body["delisted"] == 1 and _entries(tmp_path / "one.json") == []
    code, body = build_index(capsys, reader, tmp_path / "omits.json", out=tmp_path / "two.json")
    assert code == 0 and body["delisted"] == 1
    assert _entries(tmp_path / "two.json") == []  # still delisted
    assert (tmp_path / "one.json").read_bytes() == (tmp_path / "two.json").read_bytes()
    fresh = node(tmp_path, "fresh")  # a node that never saw the delisting lists it
    build_index(capsys, fresh, tmp_path / "omits.json", out=tmp_path / "three.json")
    assert len(_entries(tmp_path / "three.json")) == 1


def _checkpointed(capsys, a, path, *oids):
    _feed.publish(a, list(oids), listed=True)
    path.write_bytes(snapshot_bytes(a))
    return path


def _index(capsys, reader, *argv):
    return hub(capsys, "index", "--repo", str(reader.path.parent), *argv)


def test_a_checkpointed_feed_is_pinned_consistent_and_append_only(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    a = node(tmp_path, "a")
    _code, one = list_run(capsys, a, a_run(a, "one"))
    first = _checkpointed(capsys, a, tmp_path / "v1.json", one["oid"])
    vkey = json.loads(first.read_bytes())["vkey"]
    delisting = _delist(capsys, a, one["digest"])  # signed now, published below
    reader = node(tmp_path, "reader")
    code, body = _index(capsys, reader, "--feed", str(first), "--output", str(tmp_path / "u"))
    assert code == 0 and body["entries"] == 0 and body["unreadable_feeds"] == 1  # unpinned
    pinned = ("--log-vkey", vkey)
    code, body = _index(capsys, reader, "--feed", str(first), *pinned,
                        "--output", str(tmp_path / "i1"))  # fmt: skip
    assert code == 0 and body["entries"] == 1 and body["unreadable_feeds"] == 0
    second = _checkpointed(capsys, a, tmp_path / "v2.json", delisting["oid"])
    code, body = _index(capsys, reader, "--feed", str(second), "--output", str(tmp_path / "i2"))
    assert code == 0 and body["entries"] == 0 and body["delisted"] == 1  # pin remembered
    # the old checkpoint, which omits the delisting, is a rollback: refused, reported
    code, body = _index(capsys, reader, "--feed", str(first), "--output", str(tmp_path / "i3"))
    assert code == 0 and body["entries"] == 0 and body["unreadable_feeds"] == 1
    data = json.loads(second.read_bytes())
    data["entries"] = list(reversed(data["entries"]))  # same size, another root: forged
    (tmp_path / "fork.json").write_bytes(json.dumps(data).encode())
    code, body = _index(capsys, reader, "--feed", str(tmp_path / "fork.json"),
                        "--output", str(tmp_path / "i4"))  # fmt: skip
    assert code == 0 and body["unreadable_feeds"] == 1 and body["entries"] == 0


def test_refusals_are_reported_with_their_codes(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    a = node(tmp_path, "a")
    _code, one = list_run(capsys, a, a_run(a, "one"))
    first = _checkpointed(capsys, a, tmp_path / "v1.json", one["oid"])
    _code, two = list_run(capsys, a, a_run(a, "two"))
    second = _checkpointed(capsys, a, tmp_path / "v2.json", two["oid"])
    vkey = json.loads(first.read_bytes())["vkey"]
    node(tmp_path, "reader")
    capsys.readouterr()
    from tests.exports_helpers import tine

    code, _out, err = tine(capsys, "hub", "index", "--repo", "reader", "--feed", str(first),
                           "--output", "x2")  # fmt: skip
    assert code == 0 and "hub.feed-unpinned" in err
    tine(capsys, "hub", "index", "--repo", "reader", "--feed", str(second), "--log-vkey", vkey,
         "--output", "x3")  # fmt: skip
    code, _out, err = tine(capsys, "hub", "index", "--repo", "reader", "--feed", str(first),
                           "--output", "x4")  # fmt: skip
    assert code == 0 and "feed.rollback" in err
    # a feed whose log key the reader's bundle names as an optimizer key is refused
    log_fpr = key_fingerprint(parse_vkey(vkey)[1])
    other = node(tmp_path, "other")
    text = (other.path / "key-roles.toml").read_text("utf-8")
    text = text.replace(f'optimizer = ["{fpr("optimizer")}"]',
                        f'optimizer = ["{fpr("optimizer")}", "{log_fpr}"]')  # fmt: skip
    (other.path / "key-roles.toml").write_text(text, "utf-8")
    pin_roles(other.path)
    code, _out, err = tine(capsys, "hub", "index", "--repo", "other", "--feed", str(second),
                           "--log-vkey", vkey, "--output", "x5")  # fmt: skip
    assert code == 0 and "hub.feed-optimizer" in err


def test_feed_hub_spellings_are_aliases_with_the_schema_of_the_argv_typed(tmp_path, monkeypatch,
                                                                          capsys):  # fmt: skip
    from tests.exports_helpers import tine

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENTINE_NO_DEPRECATION", raising=False)
    node(tmp_path, "a")
    code, old, err = tine(capsys, "feed", "hub", "--repo", "a", "--json")
    assert code == 0 and "`tine feed hub` is now `tine hub verdicts`" in err
    code, new, err = tine(capsys, "hub", "verdicts", "--repo", "a", "--json")
    assert code == 0 and "deprecated" not in err and "is now" not in err
    old, new = json.loads(old), json.loads(new)
    assert (old["command"], old["schema"]) == ("feed hub", "tine-cli-feed-hub/1")
    assert (new["command"], new["schema"]) == ("hub verdicts", "tine-cli-hub-verdicts/1")
    assert new.pop("refused") == []
    assert {**new, "command": "feed hub", "schema": "tine-cli-feed-hub/1"} == old
    report = ("report", "attestation:sha256:" + "0" * 64, "--reason", "spam")
    for argv, command in ((report, "delist-verdict"), (("export", "--format", "eee"), "export")):
        code, old, _ = tine(capsys, "feed", *argv, "--repo", "a", "--json")
        code2, new, _ = tine(capsys, "hub", command, *argv[1:], "--repo", "a", "--json")
        old, new = json.loads(old), json.loads(new)
        assert code == code2 == 0 and new["command"] == f"hub {command}"
        assert new["schema"] == "tine-cli-hub-verdicts/1" and old["schema"] == "tine-cli-feed-hub/1"
        assert {k: v for k, v in new.items() if k not in ("command", "schema")} == {
            k: v for k, v in old.items() if k not in ("command", "schema")}  # fmt: skip


def test_only_delistings_the_hub_trusts_are_remembered(tmp_path, monkeypatch, capsys):
    """An untrusted key cannot grow the hub's delisting memory (or exhaust its cap)."""
    monkeypatch.chdir(tmp_path)
    a = node(tmp_path, "a", moderators=("mod", "anyone"))
    _code, listed = list_run(capsys, a, a_run(a))
    code, body = hub(capsys, "delist", listed["digest"], "--reason", "x", "--key", "anyone.key",
                     "--repo", str(a.path.parent))  # fmt: skip
    assert code == 0, body
    feed = write_feed(capsys, a, tmp_path / "feed.json")
    reader = node(tmp_path, "reader")  # trusts only "mod" as a moderator
    code, body = build_index(capsys, reader, feed, out=tmp_path / "i.json")
    assert code == 0 and body["delisted"] == 0 and body["entries"] == 1
    assert _hub_feeds.remembered(reader.path) == []
