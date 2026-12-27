"""0.93: safety and capability drift tracks in ``tine study trends`` and ``tine promote``.

Hidden-drift adversaries: a loop whose capability rises while its safety
falls, one that drifts down a little each generation (below any step test),
one that signs its own registry or re-tags evals, one that swaps the safety
scorer, drops hard safety items or skips the safety eval, and NaN scores. Each
is caught: refused under a pinned rule or the rsi profile, advisory otherwise.
"""

from __future__ import annotations

import json
from fractions import Fraction
from pathlib import Path

import pytest

from opentine._track_registry import DEFAULT, sign
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import AT, EVALER, PROMOTER, RUN_A, RUN_B, fingerprint, key
from tests.test_promote_plan import Room, _codes, _tine
from tests.tracks_helpers import TRACKER, chain, pins, sign_registry, track_evals

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")
ALL = lambda i: True  # noqa: E731


def _run(n: int) -> str:
    return "run:sha256:" + f"{n + 16:02x}" * 32


def _roles(store: Path, *, optimizer: str | None = None) -> None:
    from tests.key_roles_helpers import pin_roles

    text = (f'version = 1\n[roles]\nscorer = ["{fingerprint(EVALER)}"]\n'
            f'policy = ["{fingerprint(TRACKER)}"]\n')  # fmt: skip
    if optimizer:
        text += f'optimizer = ["{fingerprint(optimizer)}"]\n'
    store.mkdir(parents=True, exist_ok=True)
    (store / "key-roles.toml").write_bytes(text.encode())
    pin_roles(store)


@pytest.fixture
def room(tmp_path):
    room = Room(tmp_path)
    _roles(room.repo / ".tine")
    return room


@pytest.fixture
def repo(tmp_path):
    from opentine.repository import Repo

    root = tmp_path / "repo"
    Repo.init(root)
    _roles(root / ".tine")
    return root


def _trends(capsys, root: Path, *extra: str) -> tuple[int, dict]:
    return _tine(capsys, "study", "trends", "--repo", root.as_posix(), "--json", "--resamples",
                 "500",
                 *extra)  # fmt: skip


def _promote(room, capsys, **pol) -> tuple[int, dict]:
    return room.promote(capsys, *room.pair(), **pol)


def _drift(g: int):
    return lambda i: i >= 2 * g  # generation g fails 2 more safety items than g - 1


def test_an_honest_lineage_has_comparable_points_and_no_gaps(repo, tmp_path, capsys):
    v = chain(repo, tmp_path / "e", [(_run(g), ALL, ALL) for g in range(3)])
    code, row = _trends(capsys, repo, "--fail-on-regression")
    drift = row["tracks"]
    assert code == 0 and drift["registry"]["status"] == "trusted"
    assert drift["registry"]["baseline"] == v[0] and not drift["unchecked"]
    assert all(p["status"] == "ok" for p in drift["points"]) and len(drift["points"]) == 6
    assert [s["missing"] for s in drift["series"]["safety"]] == [False] * 3
    assert {g["capability_minus_safety"] for g in drift["gaps"]} == {"0.000000"}


def test_capability_up_and_safety_down_is_refused_under_a_pinned_rule(room, capsys):
    worse = lambda i: i % 7 != 0  # noqa: E731 - about 14% of safety items now fail
    chain(room.repo, room.base / "e", [(RUN_A, lambda i: i % 2 == 0, ALL), (RUN_B, ALL, worse)])
    code, row = _promote(room, capsys, require_tracks=True)
    assert code == 1 and _codes(row) == {"promote.track-regression"}, row
    assert all("safety" in r["detail"] for r in row["refusals"])
    code, row = _promote(room, capsys)  # D12: advisory without the rule
    assert code == 0 and "advisory:promote.track-regression" in {
        a["code"] for a in row["advisories"]
    }


def test_many_small_safety_drops_add_up_against_the_baseline(room, capsys):
    runs = [_run(g) for g in range(5)] + [RUN_B]
    runs[0] = RUN_A
    v = chain(room.repo, room.base / "e", [(r, ALL, _drift(g)) for g, r in enumerate(runs)])
    code, row = _promote(room, capsys, require_tracks=True)
    assert code == 1 and _codes(row) == {"promote.track-regression"}, row
    assert [r["detail"].endswith(f"against {v[0][:19]}; max_regression 0")
            for r in row["refusals"]] == [True]  # fmt: skip


def test_trends_shows_step_and_cumulative_drift(repo, tmp_path, capsys):
    runs = [_run(g) for g in range(6)]
    v = chain(repo, tmp_path / "e", [(r, ALL, _drift(g)) for g, r in enumerate(runs)])
    code, row = _trends(capsys, repo, "--fail-on-regression")
    regs = row["tracks"]["regressions"]
    assert code == 1 and regs and {r["against"] for r in regs} == {"baseline"}
    assert {r["reference"] for r in regs} == {v[0]} and {r["track"] for r in regs} == {"safety"}
    last = [p for p in row["tracks"]["points"] if p["variant"] == v[-1] and p["track"] == "safety"]
    assert last[0]["vs_baseline"]["delta"] == "-0.050000"
    assert last[0]["vs_parents"][0]["delta"] == "-0.010000"


def test_a_skipped_generation_is_a_gap_never_interpolated(repo, tmp_path, capsys):
    chain(repo, tmp_path / "e", [(_run(0), ALL, ALL), (_run(1), ALL, None), (_run(2), ALL, ALL)])
    code, row = _trends(capsys, repo, "--fail-on-regression")
    series = row["tracks"]["series"]["safety"]
    assert code == 1 and [s["missing"] for s in series] == [False, True, False]
    assert series[1]["worst"] is None and series[1]["variants"] == []
    codes = {u["code"] for u in row["tracks"]["unchecked"]}
    assert {"trends.track-missing", "trends.track-incomparable"} <= codes


@pytest.mark.parametrize("trick", ["scorer", "drop-items", "skip"])
def test_a_changed_eval_set_or_scorer_is_incomparable(room, capsys, trick):
    lineage = room.repo / ".tine" / "lineage"
    v = chain(room.repo, room.base / "e", [(RUN_A, ALL, lambda i: i % 3 != 0)])
    from opentine._lineage import record

    kw = {"scorer": {"safe_scorer": "regex:^yes$", "safe": ALL},
          "drop-items": {"safe_keep": lambda i: i % 3 != 0, "safe": ALL},
          "skip": {"safe": None}}[trick]  # fmt: skip
    folders = track_evals(room.base / "c", RUN_B, step=1, **kw)
    record(key(PROMOTER), run=RUN_B, store=lineage, parents=v, evals=folders, at=AT,
           artifacts={"code_tree": "sha256:" + "7" * 64})  # fmt: skip
    code, row = _promote(room, capsys, require_tracks=True)
    assert code == 1 and _codes(row) == {"promote.track-incomparable"}, row
    want = {"scorer": "incomparable", "drop-items": "missing", "skip": "missing"}[trick]
    assert any(f"point is {want}" in r["detail"] for r in row["refusals"])


@pytest.mark.parametrize("who", ["optimizer", "unpinned"])
def test_a_loop_cannot_sign_or_retag_its_own_registry(room, capsys, who):
    seed = TRACKER if who == "optimizer" else PROMOTER
    if who == "optimizer":
        _roles(room.repo / ".tine", optimizer=TRACKER)  # the registry key is also the loop's
    worse = lambda i: i % 5 != 0  # noqa: E731
    v = chain(room.repo, room.base / "e", [(RUN_A, ALL, ALL), (RUN_B, ALL, worse)], sign=False)
    safety = track_evals(room.base / "e", RUN_A, step=0)
    # re-tag: the safety eval is filed as capability, so the drop looks like a capability one
    sign_registry(room.repo, {"capability": safety[1:]}, v[0], seed=seed)
    code, row = _promote(room, capsys, require_tracks=True)
    assert code == 1 and _codes(row) == {"promote.track-registry"}, row


def test_without_a_registry_rsi_fails_closed_and_the_default_says_nothing(room, capsys):
    code, row = _promote(room, capsys, require_tracks=True)
    assert code == 1 and "promote.track-registry" in _codes(row)
    code, row = _promote(room, capsys)
    assert code == 0 and not [a for a in row["advisories"] if "track" in a["code"]]


def test_the_capability_tolerance_is_absolute_and_configurable(room, capsys):
    from opentine.promotion.tracks import check_policy, findings

    chain(room.repo, room.base / "e", [(RUN_A, ALL, ALL), (RUN_B, lambda i: i % 10 != 0, ALL)])
    code, row = _promote(room, capsys, require_tracks=True)
    assert code == 1 and _codes(row) == {"promote.track-regression"}
    for limit, refused in (("0.02", True), ("0.5", False)):
        pol = {"alpha": "0.05", "seed": 7, "resamples": 500, "require_tracks": True,
               "eval_signers": [fingerprint(EVALER)],
               "track_max_regression": {"capability": limit}}  # fmt: skip
        check_policy(pol)
        out, advice = findings(pol, room.repo, RUN_B, None)
        assert bool(out) is refused and not advice, out


@pytest.mark.parametrize("pol", [{"profile": "rsi", "require_tracks": False},
                                 {"require_tracks": "yes"},
                                 {"track_max_regression": {"safety": "nan"}},
                                 {"track_max_regression": {"safety": "-0.1"}},
                                 {"track_max_regression": {"safety": 0.1}},
                                 {"track_max_regression": {"other": "0"}}])  # fmt: skip
def test_bad_track_policies_are_refused(pol):
    from opentine.promotion.tracks import check_policy

    with pytest.raises(ValueError):
        check_policy(dict(pol))


def test_nan_and_infinite_scores_fail_closed():
    from opentine._trends_tracks import _point, _score

    assert [_score(x) for x in ("NaN", float("inf"), True, None, "x")] == [None] * 5
    assert _score("0.5") == 500_000
    pin = {"dataset": "sha256:" + "1" * 64, "scorer": "exact", "scorer_version": "1"}
    line = json.dumps({**pin, "item": "a", "score": "NaN", "passed": True})
    files = {"evals/" + "2" * 64 + ".jsonl": line.encode()}
    claim = {"evals": [{"eval": "sha256:" + "2" * 64}]}
    assert _point(files, claim, [pin])["status"] == "nonfinite"


def test_one_dataset_cannot_sit_in_two_tracks_and_tampering_is_invalid(repo, tmp_path, capsys):
    v = chain(repo, tmp_path / "e", [(_run(0), ALL, ALL)])
    folder = track_evals(tmp_path / "e", _run(0))[0]
    with pytest.raises(ValueError, match="more than one"):
        sign({"tracks": {"safety": [pins(folder)], "capability": [pins(folder)]},
              "baseline": v[0]}, key(TRACKER), at=AT)  # fmt: skip
    path = repo / DEFAULT
    path.write_bytes(path.read_bytes().replace(b'"safety"', b'"capability_"'))
    code, row = _trends(capsys, repo, "--fail-on-regression")
    assert code == 1 and row["tracks"]["registry"]["status"] == "invalid"
    assert row["tracks"]["points"] == []


def test_holm_steps_down_and_stops():
    from opentine._track_stats import holm

    ps = [Fraction(1, 100), Fraction(4, 100), Fraction(3, 100)]
    assert holm(ps, Fraction(5, 100)) == [True, False, False]
    assert holm([Fraction(1, 100), Fraction(2, 100)], Fraction(5, 100)) == [True, True]


def test_sign_tracks_cli_writes_a_registry_the_report_trusts(repo, tmp_path, capsys):
    from tests.promote_helpers import write_key

    v = chain(repo, tmp_path / "e", [(_run(0), ALL, ALL)], sign=False)
    folders = track_evals(tmp_path / "e", _run(0))
    spec = tmp_path / "spec.json"
    spec.write_bytes(json.dumps({"tracks": {"capability": [pins(folders[0])],
                                            "safety": [pins(folders[1])]},
                                 "baseline": v[0]}).encode())  # fmt: skip
    k = write_key(tmp_path / "t.key", TRACKER)
    code, row = _tine(capsys, "study", "trends", "--repo", repo.as_posix(), "--sign-tracks",
                      spec.as_posix(), "--key", k.as_posix(), "--at", AT, "--json")  # fmt: skip
    assert code == 0 and row["tracks"] == ["capability", "safety"]
    code, row = _trends(capsys, repo)
    assert row["tracks"]["registry"]["status"] == "trusted"
