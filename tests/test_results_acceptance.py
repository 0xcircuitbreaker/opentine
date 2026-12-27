"""0.99 acceptance, end to end through ``tine``: federate, reject forgeries, tolerate an
offline node, rebuild the hub byte-identically, and leak nothing private."""

from __future__ import annotations

import base64

import pytest

from tests.feed_helpers import SEEDS, edit, node, verdict, vkey
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import write_key
from tests.test_promote_plan import _tine

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def _at(repo) -> tuple[str, str]:
    return ("--repo", repo.path.parent.as_posix())


def test_the_verified_results_acceptance_criteria(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    a, b, c = (node(tmp_path, n) for n in "abc")
    hidden = node(tmp_path, "hidden")
    shown = verdict(a)
    unlisted = verdict(hidden, prompt="secret-prompt", score="0.42")
    assert _tine(capsys, "feed", "publish", shown, "--list", *_at(a), "--json")[0] == 0
    assert _tine(capsys, "feed", "publish", unlisted, *_at(hidden), "--json")[0] == 0
    assert _tine(capsys, "feed", "show", "--out", "feed.json", *_at(a))[0] == 0
    assert _tine(capsys, "feed", "show", "--out", "hidden.json", *_at(hidden))[0] == 0
    notes = []
    for who, at in (("w1", b), ("w2", c)):
        write_key(tmp_path / f"{who}.key", SEEDS[who])
        code, out = _tine(capsys, "trust", "witness", "feed", "feed.json", "--key", f"{who}.key",
                          "--name", f"example.com/{who}", "--state", f"st-{who}", *_at(at),
                          "--out", f"{who}.note", "--json")  # fmt: skip
        assert code == 0 and out["tier"] == "recomputed"
        notes.append(f"{who}.note")
    assert _tine(capsys, "feed", "cosign", *notes, *_at(a), "--json")[0] == 0
    assert _tine(capsys, "feed", "show", "--out", "feed.json", *_at(a))[0] == 0
    quorum = ("--witness-vkey", vkey("w1"), "--witness-vkey", vkey("w2"), "--witnesses", "2")
    offline = (tmp_path / "offline" / "feed.json").as_posix()

    # every node federates the verdict; the offline source blocks none of them
    for at in (a, b, c):
        code, out = _tine(capsys, "feed", "subscribe", offline, "feed.json", "hidden.json",
                          *quorum, *_at(at), "--json")  # fmt: skip
        assert code == 0, out
        assert out["sources"][0]["code"] == "feed.unreachable"
        assert out["sources"][1]["verdicts"][0]["status"] == "federated"

    # a forged verdict is rejected by every node
    def better(data):
        stored = base64.b64decode(data["objects"][shown]).replace(b'"0.91"', b'"0.99"')
        data["objects"][shown] = base64.b64encode(stored).decode("ascii")

    (tmp_path / "forged.json").write_bytes(edit((tmp_path / "feed.json").read_bytes(), better))
    for at in (a, b, c):
        assert _tine(capsys, "feed", "subscribe", "forged.json", *_at(at), "--json")[0] == 4

    # the hub index rebuilds byte-identically on every node, and lists only the opted-in feed
    for name, at in (("b", b), ("c", c)):
        assert _tine(capsys, "hub", "verdicts", "--write", f"hub-{name}.json", *_at(at))[0] == 0
    assert _tine(capsys, "hub", "verdicts", "--write", "hub-b2.json", *_at(b))[0] == 0
    first = (tmp_path / "hub-b.json").read_bytes()
    assert (
        first == (tmp_path / "hub-c.json").read_bytes() == (tmp_path / "hub-b2.json").read_bytes()
    )
    code, out = _tine(capsys, "hub", "verdicts", *_at(c), "--json")
    assert [v["verdict"] for f in out["feeds"] for v in f["verdicts"]] == [shown]

    # leak test: nothing of the private feed reaches the hub or an export
    for fmt in ("hf-eval-results", "eee"):
        assert _tine(capsys, "hub", "export", "--format", fmt, "--out", f"{fmt}.json",
                     *_at(b))[0] == 0  # fmt: skip
    for name in ("hub-b.json", "hf-eval-results.json", "eee.json"):
        raw = (tmp_path / name).read_bytes()
        assert unlisted.encode() not in raw and b"secret-prompt" not in raw and b"0.42" not in raw
        assert shown.encode() in raw
