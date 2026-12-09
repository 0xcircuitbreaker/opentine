"""0.99: feeds over tine serve, the hub index (opt-in, report and delist) and HF/EEE export."""

from __future__ import annotations

import json

import pytest

from opentine import _feed, _feed_hub, _feed_subscribe
from opentine._feed import FeedError
from opentine._feed_push import push
from tests._auth_helpers import call, make_app
from tests.feed_helpers import WsgiOpener, edit, node, snapshot_bytes, verdict, write
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
T = "/v1/tenants/acme"
URL = "http://feeds.invalid" + T


def _subscribe(repo, *sources, **kw):
    return _feed_subscribe.subscribe(repo.path, list(sources), witness_vkeys=[], quorum=0, **kw)


def test_serve_stores_append_only_snapshots_and_subscribers_read_them(tmp_path):
    a, b = node(tmp_path, "a"), node(tmp_path, "b")
    app = make_app(tmp_path / "remote")
    opener = WsgiOpener(app)
    assert call(app, "GET", T + "/feed")[0] == 404
    _feed.publish(a, [verdict(a)])
    old = snapshot_bytes(a)
    assert push(URL, old, None, opener=opener)["size"] == 1
    _feed.publish(a, [verdict(a, prompt="two")])
    assert push(URL, snapshot_bytes(a), None, opener=opener)["size"] == 2
    status, _, body = call(app, "PUT", T + "/feed", raw=old)  # a rollback upload
    assert status == 409 and json.loads(body)["code"] == "feed.rollback"
    forged = edit(snapshot_bytes(a), lambda d: d["objects"].update(
        {d["entries"][0]: d["objects"][d["entries"][1]]}))  # fmt: skip
    status, _, body = call(app, "PUT", T + "/feed", raw=forged)
    assert status == 409 and json.loads(body)["code"] == "verdict.forged"
    assert call(app, "GET", T + "/feed", token=None)[0] in (401, 403)
    assert call(app, "GET", "/v1/tenants/other/feed", token="writer-token")[0] in (403, 404)
    result = _subscribe(b, URL, opener=opener)
    assert result["ok"] and result["sources"][0]["size"] == 2
    assert [v["status"] for v in result["sources"][0]["verdicts"]] == ["federated"] * 2


def test_hub_lists_only_opted_in_feeds_and_rebuilds_byte_identically(tmp_path):
    public, private, sub = node(tmp_path, "pub"), node(tmp_path, "priv"), node(tmp_path, "s")
    shown = verdict(public)
    _feed.publish(public, [shown], listed=True)
    secret = verdict(private, prompt="secret")
    _feed.publish(private, [secret])  # private by default
    sources = [write(tmp_path / "p.json", snapshot_bytes(public)),
               write(tmp_path / "q.json", snapshot_bytes(private))]  # fmt: skip
    assert _subscribe(sub, *sources)["ok"]
    first = _feed_hub.index_bytes(sub.path)
    listed = [v["verdict"] for f in _feed_hub.index(sub.path)["feeds"] for v in f["verdicts"]]
    assert listed == [shown] and secret.encode() not in first  # leak check
    # a rebuild from the same feeds, in another node, gives the same bytes
    again = node(tmp_path, "again")
    assert _subscribe(again, *reversed(sources))["ok"]
    assert _feed_hub.index_bytes(again.path) == first
    assert _feed_hub.index(sub.path, query="refunds")["feeds"]
    assert not _feed_hub.index(sub.path, query="no-such-task")["feeds"]
    _feed_hub.report(sub.path, shown, "the scorer was misconfigured")
    assert _feed_hub.index(sub.path)["feeds"] == [] and _feed_hub.index(sub.path)["delisted"] == 1
    with pytest.raises(FeedError):
        _feed_hub.report(sub.path, shown, "")
    # withdrawing the listing hides the feed on the next subscribe
    _feed.publish(public, [verdict(public, prompt="3")], listed=False)
    assert _subscribe(again, write(tmp_path / "p2.json", snapshot_bytes(public)))["ok"]
    assert all(f["origin"] != _feed.origin(public) for f in _feed_hub.index(again.path)["feeds"])


def test_exports_link_each_result_to_its_feed_entry(tmp_path):
    a, b = node(tmp_path, "a"), node(tmp_path, "b")
    oid = verdict(a)
    _feed.publish(a, [oid], listed=True)
    assert _subscribe(b, write(tmp_path / "f.json", snapshot_bytes(a)))["ok"]
    hf = _feed_hub.export(b.path, "hf-eval-results", "https://example.com/bundle.tine")
    eee = _feed_hub.export(b.path, "eee")
    [row] = hf["results"]
    assert (row["dataset"], row["metric"], row["value"]) == ("main", "pass_rate", "0.91")
    assert row["source"]["verification"]["verdict"] == oid
    assert row["source"]["verification"]["bundle"] == "https://example.com/bundle.tine"
    assert eee["results"][0]["provenance"]["verification"]["feed"] == _feed.origin(a)
    assert hf["assumed_fields"] is True
    with pytest.raises(FeedError):
        _feed_hub.export(b.path, "csv")
