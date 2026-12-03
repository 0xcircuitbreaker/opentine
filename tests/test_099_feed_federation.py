"""0.99: three local nodes federate a verdict; forged and replayed verdicts are rejected."""

from __future__ import annotations

import base64
import json
import shutil

import pytest

from opentine import _feed, _feed_subscribe
from opentine._feed import FeedError
from opentine._feed_witness import witness_feed
from opentine.kernel import canonical_json
from opentine.repository._tlog_note import stored_vkey
from tests.feed_helpers import (
    SEEDS,
    STAMP,
    edit,
    node,
    snapshot_bytes,
    verdict,
    vkey,
    write,
)
from tests.issues_helpers import put_run
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import key

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
WITNESSES = [vkey("w1"), vkey("w2")]


def _cosigned(tmp_path, publisher, witnesses_at, tier="recomputed"):
    """Each witness node cosigns the publisher's snapshot; the publisher merges them."""
    raw = snapshot_bytes(publisher)
    notes = []
    for who, repo in witnesses_at:
        out = witness_feed(raw, key(SEEDS[who]), f"example.com/{who}", tmp_path / f"state-{who}",
                           store=repo.path, tier=tier, timestamp=STAMP)  # fmt: skip
        notes.append(out["checkpoint"].encode("utf-8"))
    _feed.cosign(publisher, notes)
    return snapshot_bytes(publisher)


def _subscribe(repo, *sources, quorum=2, witnesses=WITNESSES, **kw):
    return _feed_subscribe.subscribe(repo.path, list(sources), witness_vkeys=witnesses,
                                     quorum=quorum, **kw)  # fmt: skip


def _statuses(result):
    return [(v["status"], v["code"]) for s in result["sources"] for v in s["verdicts"]]


def test_three_nodes_federate_a_verdict(tmp_path):
    a, b, c = (node(tmp_path, n) for n in "abc")
    oid = verdict(a)
    published = _feed.publish(a, [oid], listed=True)
    assert published["size"] == 1 and oid in _feed.entries(a)
    snap = write(tmp_path / "feed.json", _cosigned(tmp_path, a, [("w1", b), ("w2", c)]))
    for repo in (a, b, c):
        result = _subscribe(repo, snap)
        assert result["ok"], result
        assert _statuses(result) == [("federated", "")]
        assert result["sources"][0]["witnesses"] == ["example.com/w1", "example.com/w2"]
    # one witness short of the subscriber's quorum: trusted but pending, never federated
    lone = node(tmp_path, "lone")
    one = _subscribe(lone, snap, quorum=3)
    assert _statuses(one) == [("pending", "verdict.quorum")]


def test_forged_verdicts_are_rejected_by_every_node(tmp_path):
    a, b, c = (node(tmp_path, n) for n in "abc")
    good, stranger, optimizer = (
        verdict(a),
        verdict(a, "stranger", prompt="s"),
        verdict(a, "optimizer", prompt="o"),
    )
    _feed.publish(a, [good, stranger, optimizer])
    raw = _cosigned(tmp_path, a, [("w1", b), ("w2", c)], tier="attested")

    def tamper(data):  # the publisher swaps in a better score: the bytes no longer hash
        stored = base64.b64decode(data["objects"][good])
        data["objects"][good] = base64.b64encode(stored.replace(b'"0.91"', b'"0.99"')).decode()

    forged = write(tmp_path / "forged.json", edit(raw, tamper))
    for repo in (a, b, c):
        result = _subscribe(repo, forged)
        assert not result["ok"]
        assert _statuses(result) == [("rejected", "verdict.forged"),
                                     ("rejected", "verdict.signer-untrusted"),
                                     ("rejected", "verdict.signer-untrusted")]  # fmt: skip
    # a recomputing witness refuses to cosign a feed holding an untrusted verdict
    with pytest.raises(FeedError, match="do not verify here"):
        witness_feed(raw, key(SEEDS["w1"]), "example.com/w1", tmp_path / "w1-re", store=b.path,
                     timestamp=STAMP)  # fmt: skip


def test_replayed_checkpoint_and_cosignatures_are_rejected(tmp_path):
    a, b, c = (node(tmp_path, n) for n in "abc")
    first = verdict(a)
    _feed.publish(a, [first])
    old = write(tmp_path / "old.json", _cosigned(tmp_path, a, [("w1", b), ("w2", c)]))
    _feed.publish(a, [verdict(a, prompt="second")])
    new = write(tmp_path / "new.json", _cosigned(tmp_path, a, [("w1", b), ("w2", c)]))
    for repo in (a, b, c):
        assert _subscribe(repo, new)["ok"]
        replay = _subscribe(repo, old)  # the old checkpoint served again: a rollback
        assert replay["sources"][0]["code"] == "feed.rollback" and not replay["ok"]
    # an attacker's own feed carries the same verdict and copies the witness lines
    evil = node(tmp_path, "evil")
    shutil.copytree(a.path / "objects", evil.path / "objects", dirs_exist_ok=True)
    _feed.publish(evil, [first])
    lines = json.loads((tmp_path / "new.json").read_bytes())["checkpoint"].split("\n\n", 1)[1]
    lines = "".join(f"{line}\n" for line in lines.splitlines() if "example.com/w" in line)
    own = _feed.checkpoint(evil).decode("utf-8")
    copied = edit(snapshot_bytes(evil), lambda d: d.update(checkpoint=own + lines))
    for repo in (a, b, c):
        result = _subscribe(repo, write(tmp_path / "copied.json", copied))
        assert result["sources"][0]["witnesses"] == []  # copied lines verify on nothing
        assert _statuses(result) == [("replayed", "verdict.replayed")]


def test_forked_and_truncated_feeds_are_refused(tmp_path):
    a, b = node(tmp_path, "a"), node(tmp_path, "b")
    _feed.publish(a, [verdict(a)])
    base = write(tmp_path / "base.json", snapshot_bytes(a))
    assert _subscribe(b, base, quorum=1, witnesses=[])["ok"]
    # the same log key signs two different next entries: a split view
    log = _feed.root(a)
    saved = {p.relative_to(log).as_posix(): p.read_bytes() for p in log.rglob("*") if p.is_file()}
    _feed.publish(a, [verdict(a, prompt="left")])
    left = snapshot_bytes(a)
    for rel, data in saved.items():
        (log / rel).write_bytes(data)
    _feed.publish(a, [verdict(a, prompt="right")])
    right = snapshot_bytes(a)
    assert _subscribe(b, write(tmp_path / "left.json", left), quorum=1, witnesses=[])["ok"]
    forked = _subscribe(b, write(tmp_path / "right.json", right), quorum=1, witnesses=[])
    assert forked["sources"][0]["code"] == "feed.fork"
    w = tmp_path / "w-state"
    witness_feed(left, key(SEEDS["w1"]), "example.com/w1", w, store=b.path, tier="attested",
                 timestamp=STAMP)  # fmt: skip
    with pytest.raises(FeedError) as caught:
        witness_feed(right, key(SEEDS["w1"]), "example.com/w1", w, store=b.path,
                     tier="attested", timestamp=STAMP)  # fmt: skip
    assert caught.value.code == "feed.fork"
    short = edit(right, lambda d: d.update(entries=d["entries"][:-1]))
    cut = _subscribe(b, write(tmp_path / "short.json", short), quorum=1, witnesses=[])
    assert cut["sources"][0]["code"] == "feed.truncated"
    # state never moved past the accepted left view
    assert [s["size"] for s in _feed_subscribe.states(b.path)] == [2]
    assert json.loads(left)["vkey"] == stored_vkey(log)


def test_duplicate_and_optimizer_witnesses_never_count(tmp_path):
    a, b = node(tmp_path, "a"), node(tmp_path, "b")
    _feed.publish(a, [verdict(a)])
    raw = snapshot_bytes(a)
    notes = []
    # w1 cosigns under two names, the optimizer key cosigns as a "witness"
    for who, name in (("w1", "example.com/w1"), ("w1", "example.com/w1-again"),
                      ("optimizer", "example.com/opt")):  # fmt: skip
        out = witness_feed(raw, key(SEEDS[who]), name, tmp_path / f"s-{name[12:]}", store=None,
                           tier="attested", timestamp=STAMP)  # fmt: skip
        notes.append(out["checkpoint"].encode("utf-8"))
    _feed.cosign(a, notes)
    snap = write(tmp_path / "s.json", snapshot_bytes(a))
    vkeys = [vkey("w1"), vkey("w1", "example.com/w1-again"), vkey("optimizer", "example.com/opt")]
    result = _subscribe(b, snap, quorum=2, witnesses=vkeys)
    row = result["sources"][0]
    assert row["witnesses"] == ["example.com/w1"]
    codes = sorted(r["code"] for r in row["refused_witnesses"])
    assert codes == ["witness.duplicate", "witness.optimizer"]
    assert _statuses(result) == [("pending", "verdict.quorum")]


def test_an_offline_node_does_not_block_the_others(tmp_path):
    a, b, c = (node(tmp_path, n) for n in "abc")
    _feed.publish(a, [verdict(a)])
    snap = write(tmp_path / "feed.json", _cosigned(tmp_path, a, [("w1", b), ("w2", c)]))
    offline = (tmp_path / "gone" / "feed.json").as_posix()
    result = _subscribe(c, offline, snap)
    assert result["ok"]
    assert [s["code"] for s in result["sources"]] == ["feed.unreachable", ""]
    assert _statuses(result) == [("federated", "")]


def test_without_a_pinned_trust_bundle_nothing_counts(tmp_path, monkeypatch):
    a, b = node(tmp_path, "a"), node(tmp_path, "b")
    _feed.publish(a, [verdict(a)])
    raw = snapshot_bytes(a)
    (b.path / "trust-bundle.note").unlink()  # the pinned owner's bundle is gone: fail closed
    result = _subscribe(b, write(tmp_path / "f.json", raw), quorum=1, witnesses=WITNESSES)
    assert _statuses(result) == [("pending", "verdict.unpinned")]
    assert {r["code"] for r in result["sources"][0]["refused_witnesses"]} == {"witness.unpinned"}
    with pytest.raises(FeedError, match="do not verify here"):
        witness_feed(raw, key(SEEDS["w1"]), "example.com/w1", tmp_path / "w", store=b.path,
                     timestamp=STAMP)  # fmt: skip


def test_publish_refuses_unsigned_unbound_and_duplicate_entries(tmp_path):
    a = node(tmp_path, "a")
    run = put_run(a, "x")
    with pytest.raises(FeedError, match="not an attestation"):
        _feed.publish(a, [run])
    unsigned = a.put("attestation", {"claim": {}, "evidence_ids": [], "signer": "me",
                                     "signature": None, "target_id": run})  # fmt: skip
    with pytest.raises(FeedError) as caught:
        _feed.publish(a, [unsigned])
    assert caught.value.code == "feed.unsigned"
    oid = verdict(a)
    _feed.publish(a, [oid])
    with pytest.raises(FeedError) as caught:
        _feed.publish(a, [oid])
    assert caught.value.code == "feed.duplicate"
    from opentine.repository._holds import HoldError, holds_path, read_holds, release

    assert {"oid": oid, "target": _feed.HOLD + _feed.origin(a)} in read_holds(holds_path(a))
    with pytest.raises(HoldError, match="published feed entry"):
        release(a, oid)  # a prune can never delete what the feed serves
    assert canonical_json(_feed.snapshot(a)) == canonical_json(_feed.snapshot(a))
