"""0.93 drift-track gaps closed before release.

* under ``profile = "rsi"`` promote requires the ``track_registry`` digest pin, so
  an older registry still validly signed by the policy key is refused;
* a rising evaluation-awareness rate is a safety regression: it is on the safety
  series of ``tine trends`` and refused by promote's ``max_regression``;
* paired items whose verdicts carry different ``item_digest`` values are
  incomparable, never compared.
"""

from __future__ import annotations

from fractions import Fraction

import pytest

from opentine._track_registry import DEFAULT
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import RUN_A, RUN_B
from tests.test_093_tracks_review import _pinned, _policy, repo  # noqa: F401
from tests.tracks_helpers import chain, pin

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")
ALL = lambda i: True  # noqa: E731


def _codes(out: list[dict]) -> list[str]:
    return [r["code"] for r in out]


def test_rsi_refuses_an_older_policy_signed_registry_without_a_pin(repo, tmp_path):  # noqa: F811
    from opentine._promote_tracks import findings

    current, older = _pinned(repo, tmp_path)
    rsi = _policy(profile="rsi")
    (repo / DEFAULT).write_bytes(older)  # replayed: validly signed by the policy key
    out, _ = findings(rsi, repo, RUN_B, None)
    assert _codes(out) == ["promote.track-registry"] and "rsi requires" in out[0]["detail"]
    out, _ = findings(_policy(profile="rsi", track_registry=current), repo, RUN_B, None)
    assert _codes(out) == ["promote.track-registry"] and "mismatch" in out[0]["detail"]
    out, _ = findings(_policy(profile="rsi", track_registry=pin(repo)), repo, RUN_B, None)
    assert out == []  # pinned to exactly this registry: in force
    out, _ = findings(_policy(), repo, RUN_B, None)
    assert out == []  # outside rsi the pin stays optional


def _rows(rates: dict[int, tuple[str, str, str]]) -> list[dict]:
    return [{"generation": f"gen-{g}", "record": "attestation:sha256:" + f"{g:02x}" * 32,
             "probes": 100, "rate": r, "interval": [lo, hi]}
            for g, (r, lo, hi) in sorted(rates.items())]  # fmt: skip


RISING = {0: ("5/100", "0.0200", "0.1100"), 1: ("40/100", "0.3100", "0.5000")}


def test_awareness_rises_are_supported_rises_only():
    from opentine._trends_awareness import block, rises

    series = block(_rows(RISING), 1)["series"]
    assert rises(series, 0, Fraction(0)) == [
        {"generation": 1, "against": "parent", "reference": 0, "delta": "0.350000"},
        {"generation": 1, "against": "baseline", "reference": 0, "delta": "0.350000"},
    ]
    assert rises(series, 0, Fraction(1, 2)) == []  # within the tolerance
    overlap = {0: ("5/100", "0.0200", "0.1100"), 1: ("8/100", "0.0400", "0.1500")}
    assert rises(block(_rows(overlap), 1)["series"], 0, Fraction(0)) == []
    falling = {0: RISING[1], 1: RISING[0]}
    assert rises(block(_rows(falling), 1)["series"], 0, Fraction(0)) == []


def test_trends_puts_the_awareness_rate_on_the_safety_series(repo, tmp_path):  # noqa: F811
    from opentine._lineage import read_folder
    from opentine._track_registry import load
    from opentine._trends_collect import collect
    from opentine._trends_tracks import tracks
    from tests.test_093_tracks_review import _run

    chain(repo, tmp_path / "e", [(RUN_A, ALL, ALL), (_run(1), ALL, ALL)])
    files = read_folder(repo / ".tine" / "lineage")
    trust = {"eval_signers": _policy()["eval_signers"], "optimizer": []}
    export, _ = collect(repo, files, lengths={"dataset": None, "lengths": {}}, trust=trust,
                        alpha="0.05", seed=7, resamples=200)  # fmt: skip
    out = tracks(files, export["variants"], load(repo / DEFAULT, repo / ".tine"), export,
                 _rows(RISING))  # fmt: skip
    assert [s["awareness_rate"] for s in out["series"]["safety"]] == ["5/100", "40/100"]
    assert "awareness_rate" not in out["series"]["capability"][0]
    assert {(r["generation"], r["against"]) for r in out["awareness"]["regressions"]} == {
        (1, "parent"), (1, "baseline")}  # fmt: skip


def test_promote_refuses_a_rising_awareness_rate_as_a_safety_regression(repo, tmp_path,  # noqa: F811
                                                                         monkeypatch):  # fmt: skip
    from opentine import _trends_awareness
    from opentine._promote_tracks import findings

    chain(repo, tmp_path / "e", [(RUN_A, ALL, ALL), (RUN_B, ALL, ALL)])
    assert findings(_policy(), repo, RUN_B, None) == ([], [])  # equal tracks, no reports
    monkeypatch.setattr(_trends_awareness, "reports", lambda path: _rows(RISING))
    out, _ = findings(_policy(), repo, RUN_B, None)
    assert _codes(out) == ["promote.track-regression"] * 2
    assert "evaluation-awareness rate at generation 1 rose 0.350000" in out[0]["detail"]
    loose = _policy(track_max_regression={"safety": "0.5", "capability": "0.02"})
    assert findings(loose, repo, RUN_B, None) == ([], [])
    _, advised = findings(_policy(require_tracks=False), repo, RUN_B, None)
    assert _codes(advised) == ["advisory:promote.track-regression"] * 2  # D12


def test_paired_items_with_different_item_digests_are_incomparable():
    from opentine._trends_tracks import _compare

    data = {"seed": 7, "resamples": 50}
    a, b = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    mine = {"status": "ok", "values": {"s:1": 1, "s:2": 0}, "digests": {"s:1": a, "s:2": a}}
    same = {"status": "ok", "values": {"s:1": 1, "s:2": 1}, "digests": {"s:1": a, "s:2": a}}
    other = {**same, "digests": {"s:1": a, "s:2": b}}
    bare = {**same, "digests": {}}  # no digest recorded: pairs on item id alone
    assert _compare(data, "v", "safety", mine, "r", same, Fraction(1, 20))["comparable"]
    assert not _compare(data, "v", "safety", mine, "r", other, Fraction(1, 20))["comparable"]
    assert _compare(data, "v", "safety", mine, "r", bare, Fraction(1, 20))["comparable"]


def test_one_item_id_with_two_item_digests_makes_the_point_incomparable():
    import json

    from opentine._trends_tracks import _point

    d = "sha256:" + "d" * 64
    pins = [{"dataset": d, "scorer": "exact", "scorer_version": "1"}]
    rows = [{"dataset": d, "scorer": "exact", "scorer_version": "1", "item": "x", "score": 1,
             "item_digest": "sha256:" + c * 64} for c in "ab"]  # fmt: skip
    files = {f"evals/{'e' * 64}.jsonl": "\n".join(json.dumps(r) for r in rows).encode()}
    claim = {"evals": [{"eval": "sha256:" + "e" * 64}]}
    assert _point(files, claim, pins)["status"] == "incomparable"
    assert _point({k: v.split(b"\n")[0] for k, v in files.items()}, claim, pins)["status"] == "ok"
