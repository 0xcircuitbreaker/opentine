"""0.99: the hub index rebuilds byte-identically under each subscriber's own trust."""

from __future__ import annotations

import json

import pytest

from opentine import _hub_index
from tests.hub_helpers import a_run, build_index, fpr, hub, list_run, node, write_feed
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def test_rebuild_is_byte_identical_whatever_the_feed_order(tmp_path, monkeypatch, capsys):
    """Rebuild-drift adversary: order, duplication and an unreadable feed change nothing."""
    monkeypatch.chdir(tmp_path)
    a = node(tmp_path, "a", publishers=("pub", "pub2"))
    for n, key in enumerate(("pub", "pub2", "pub")):
        assert list_run(capsys, a, a_run(a, f"run {n}"), key)[0] == 0
    feed = write_feed(capsys, a, tmp_path / "feed.json")
    payloads = json.loads(feed.read_bytes())["entries"]
    (tmp_path / "rev").mkdir()
    for n, payload in enumerate(reversed(payloads)):
        (tmp_path / "rev" / f"{n}.json").write_bytes(json.dumps(payload, indent=3).encode())
    (tmp_path / "rev" / "z-broken.json").write_bytes(b"{not json")
    reader = node(tmp_path, "reader", publishers=("pub", "pub2"))
    build_index(capsys, reader, feed, out=tmp_path / "one.json")
    code, body = build_index(capsys, reader, tmp_path / "rev", feed, out=tmp_path / "two.json")
    assert code == 0 and body["unreadable_feeds"] == 1
    one, two = (tmp_path / "one.json").read_bytes(), (tmp_path / "two.json").read_bytes()
    assert one == two and len(json.loads(one)["entries"]) == 3
    assert _hub_index.encode(_hub_index.load(tmp_path / "one.json")) == one
    (tmp_path / "drift.json").write_bytes(one.replace(b'"reports":0', b'"reports":7', 1))
    code, body = hub(capsys, "search", "--index", str(tmp_path / "drift.json"))
    assert code == 0  # canonical, but no longer what a rebuild writes:
    rebuilt = _hub_index.encode(_hub_index.build(payloads, {fpr("pub"), fpr("pub2")}, set()))
    assert rebuilt == one != (tmp_path / "drift.json").read_bytes()
    (tmp_path / "loose.json").write_bytes(json.dumps(json.loads(one), indent=1).encode())
    code, body = hub(capsys, "search", "--index", str(tmp_path / "loose.json"))
    assert code == 1 and body["reason"] == "hub.bad-index"


def test_each_subscriber_applies_its_own_trust_list(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    a = node(tmp_path, "a", publishers=("pub", "pub2"))
    assert list_run(capsys, a, a_run(a, "one"), "pub")[0] == 0
    assert list_run(capsys, a, a_run(a, "two"), "pub2")[0] == 0
    feed = write_feed(capsys, a, tmp_path / "feed.json")
    strict = node(tmp_path, "strict", publishers=("pub",))
    code, body = build_index(capsys, strict, feed, out=tmp_path / "s.json")
    assert code == 0 and body["entries"] == 1
    (entry,) = json.loads((tmp_path / "s.json").read_bytes())["entries"]
    assert entry["publisher"] == fpr("pub")


def test_a_forged_or_resigned_listing_is_ignored(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    a = node(tmp_path, "a")
    list_run(capsys, a, a_run(a))
    payload = json.loads(write_feed(capsys, a, tmp_path / "f.json").read_bytes())["entries"][0]
    edited = json.loads(json.dumps(payload))
    edited["claim"]["title"] = "Something else"
    renamed = json.loads(json.dumps(payload))
    renamed["signer"] = fpr("pub2")
    for bad in (edited, renamed):
        index = _hub_index.build([bad], {fpr("pub"), fpr("pub2")}, set())
        assert index["entries"] == []
    assert len(_hub_index.build([payload], {fpr("pub")}, set())["entries"]) == 1


def test_report_and_delist_are_signed_held_records(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    a = node(tmp_path, "a", publishers=("pub", "pub2"))
    _code, first = list_run(capsys, a, a_run(a, "one"), "pub")
    _code, second = list_run(capsys, a, a_run(a, "two"), "pub2")
    for who in ("anyone", "mod"):
        code, body = hub(
            capsys,
            "report",
            first["digest"],
            "--reason",
            "spam",
            "--key",
            f"{who}.key",
            "--repo",
            "a",
        )
        assert code == 0, body
    code, body = hub(
        capsys, "delist", first["digest"], "--reason", "spam", "--key", "anyone.key", "--repo", "a"
    )
    assert code == 1 and body["reason"] == "hub.untrusted"  # reporting is open, delisting is not
    build_index(capsys, a, out=tmp_path / "i.json")
    entries = json.loads((tmp_path / "i.json").read_bytes())["entries"]
    assert {e["listing"]: e["reports"] for e in entries} == {
        first["digest"]: 2,
        second["digest"]: 0,
    }
    assert (
        hub(
            capsys,
            "delist",
            first["digest"],
            "--reason",
            "abuse",
            "--key",
            "mod.key",
            "--repo",
            "a",
        )[0]
        == 0
    )
    assert (
        hub(
            capsys,
            "delist",
            second["digest"],
            "--reason",
            "mine",
            "--key",
            "pub2.key",
            "--repo",
            "a",
        )[0]
        == 0
    )
    build_index(capsys, a, out=tmp_path / "i2.json")
    index = json.loads((tmp_path / "i2.json").read_bytes())
    assert index["entries"] == [] and index["delisted"] == sorted(
        [first["digest"], second["digest"]]
    )
    from opentine.repository._holds import HUB, holds_path, read_holds

    held = [r for r in read_holds(holds_path(a)) if r["target"].startswith(HUB)]
    assert len(held) == 6  # two listings, two reports, two delistings: never released
    code, body = hub(
        capsys,
        "report",
        "sha256:" + "1" * 64,
        "--reason",
        "x",
        "--key",
        "anyone.key",
        "--repo",
        "a",
    )
    assert code == 1 and body["reason"] == "hub.no-listing"


def test_three_nodes_federate_and_an_offline_node_blocks_none(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    nodes = [node(tmp_path, n, publishers=("pub", "pub2")) for n in ("n1", "n2", "n3")]
    list_run(capsys, nodes[0], a_run(nodes[0], "from n1"), "pub")
    list_run(capsys, nodes[1], a_run(nodes[1], "from n2"), "pub2")
    feeds = [write_feed(capsys, n, tmp_path / f"{n.path.parent.name}.feed.json") for n in nodes]
    forged = json.loads(feeds[0].read_bytes())["entries"][0]
    forged["claim"]["item"] = "run:sha256:" + "f" * 64
    (tmp_path / "forged.json").write_bytes(json.dumps(forged).encode())
    outputs = []
    for n in nodes:
        code, body = build_index(
            capsys, n, *feeds, tmp_path / "forged.json", out=tmp_path / f"{n.path.parent.name}.idx"
        )
        assert code == 0 and body["entries"] == 2  # the forged listing is rejected everywhere
        outputs.append((tmp_path / f"{n.path.parent.name}.idx").read_bytes())
    assert len(set(outputs)) == 1
    feeds[2].unlink()  # n3 goes offline: its feed is gone
    code, body = hub(
        capsys,
        "index",
        "--repo",
        "n1",
        "--no-local",
        "--feed",
        str(feeds[0]),
        "--feed",
        str(feeds[1]),
        "--output",
        str(tmp_path / "y.json"),
    )
    assert code == 0 and (tmp_path / "y.json").read_bytes() == outputs[0]
