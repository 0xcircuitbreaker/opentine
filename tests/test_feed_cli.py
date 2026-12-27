"""0.99: the feed through the ``tine`` CLI, every --json output validated against its schema."""

from __future__ import annotations

import base64

import pytest

from tests.feed_helpers import SEEDS, edit, node, verdict, vkey
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import write_key
from tests.test_promote_plan import _tine

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def test_three_nodes_federate_through_the_cli(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    a, b, c = (node(tmp_path, n) for n in "abc")
    oid = verdict(a)
    repo = ("--repo", (tmp_path / "a").as_posix())
    code, out = _tine(capsys, "feed", "publish", oid, "--list", *repo, "--json")
    assert code == 0 and out["size"] == 1 and out["listed"] is True
    assert _tine(capsys, "feed", "show", "--out", "feed.json", *repo)[0] == 0
    for who, at in (("w1", b), ("w2", c)):
        write_key(tmp_path / f"{who}.key", SEEDS[who])
        code, out = _tine(capsys, "trust", "witness", "feed", "feed.json", "--key", f"{who}.key",
                          "--name", f"example.com/{who}", "--state", f"st-{who}",
                          "--repo", at.path.parent.as_posix(), "--out", f"{who}.note",
                          "--json")  # fmt: skip
        assert code == 0 and out["tier"] == "recomputed"
    code, out = _tine(capsys, "feed", "cosign", "w1.note", "w2.note", *repo, "--json")
    assert code == 0 and out["signatures"] == 3
    assert _tine(capsys, "feed", "show", "--out", "feed.json", *repo)[0] == 0
    witnesses = ("--witness-vkey", vkey("w1"), "--witness-vkey", vkey("w2"), "--witnesses", "2")
    for at in (a, b, c):
        code, out = _tine(capsys, "feed", "subscribe", "feed.json", *witnesses,
                          "--repo", at.path.parent.as_posix(), "--json")  # fmt: skip
        assert code == 0 and out["sources"][0]["verdicts"][0]["status"] == "federated"
    code, out = _tine(capsys, "hub", "verdicts", "--repo", (tmp_path / "b").as_posix(), "--json")
    assert [v["verdict"] for v in out["feeds"][0]["verdicts"]] == [oid]
    code, out = _tine(capsys, "hub", "export", "--format", "hf-eval-results", "--repo",
                      (tmp_path / "c").as_posix(), "--json")  # fmt: skip
    assert out["results"][0]["source"]["verification"]["verdict"] == oid
    code, out = _tine(capsys, "feed", "status", "--repo", (tmp_path / "c").as_posix(), "--json")
    assert out["feeds"][0]["verdicts"] == {"federated": 1}

    # a forged snapshot exits 4 on every node
    def better(data):
        stored = base64.b64decode(data["objects"][oid]).replace(b'"0.91"', b'"0.99"')
        data["objects"][oid] = base64.b64encode(stored).decode("ascii")

    (tmp_path / "forged.json").write_bytes(edit((tmp_path / "feed.json").read_bytes(), better))
    for at in (a, b, c):
        code, _ = _tine(capsys, "feed", "subscribe", "forged.json", "--repo",
                        at.path.parent.as_posix(), "--json")  # fmt: skip
        assert code == 4
