"""Review adversaries for the 0.93 drift tracks: a loop holding only its optimizer key.

* citing many parents (or recording its run as many variants) must not widen the
  Holm family and so hide a supported safety drop;
* replaying an older registry, still validly signed by the policy key, must not
  pass when the policy pins the registry it means.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from opentine._lineage import record
from opentine._track_registry import DEFAULT
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import AT, EVALER, PROMOTER, RUN_A, RUN_B, fingerprint, key
from tests.test_tracks import _roles
from tests.tracks_helpers import chain, sign_registry, track_evals

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")
ALL = lambda i: True  # noqa: E731


def _run(n: int) -> str:
    return "run:sha256:" + f"{n + 64:02x}" * 32


def _policy(**extra) -> dict:
    from opentine.promotion.tracks import check_policy

    pol = {"alpha": "0.05", "seed": 7, "resamples": 200, "require_tracks": True,
           "eval_signers": [fingerprint(EVALER)], **extra}  # fmt: skip
    check_policy(pol)
    return pol


@pytest.fixture
def repo(tmp_path):
    from opentine.repository import Repo

    root = tmp_path / "repo"
    Repo.init(root)
    _roles(root / ".tine")
    return root


def _artifact(n: int) -> dict[str, str]:
    return {"code_tree": "sha256:" + f"{n:02x}" * 32}


def test_citing_many_parents_cannot_dilute_holm_and_hide_a_safety_drop(repo, tmp_path):
    from opentine.promotion.tracks import findings

    lineage, n = repo / ".tine" / "lineage", 30
    first = track_evals(tmp_path / "e", RUN_A, n=n)
    root = record(key(PROMOTER), run=RUN_A, store=lineage, evals=first, at=AT,
                  artifacts=_artifact(1))["variant"]  # fmt: skip
    sign_registry(repo, {"capability": first[:1], "safety": first[1:]}, root)
    parents = [root]
    for g in range(1, 36):  # equal siblings the candidate cites as extra parents
        folders = track_evals(tmp_path / "e", _run(g), n=n, step=g)
        parents.append(
            record(
                key(PROMOTER),
                run=_run(g),
                store=lineage,
                parents=[root],
                evals=folders,
                at=AT,
                artifacts=_artifact(g + 1),
            )["variant"]
        )
    bad = track_evals(tmp_path / "e", RUN_B, safe=lambda i: i % 2 == 0, n=n, step=50)
    record(key(PROMOTER), run=RUN_B, store=lineage, parents=parents, evals=bad, at=AT,
           artifacts=_artifact(99))  # fmt: skip
    out, advice = findings(_policy(), repo, RUN_B, None)
    assert {r["code"] for r in out} == {"promote.track-regression"} and not advice, out


def test_counted_takes_one_hypothesis_per_track_and_reference_kind():
    from fractions import Fraction

    from opentine.promotion.tracks import counted

    drop = {"against": "p0", "comparable": True, "n": 4, "_sums": [-4_000_000] * 199}
    flat = {"against": "p1", "comparable": True, "n": 4, "_sums": [0] * 199}
    point = {"track": "safety", "vs_baseline": None}
    tests = [(point, drop)] + [(point, dict(flat)) for _ in range(500)]
    hits = counted(tests, {"safety": Fraction(0), "capability": Fraction(1, 50)}, Fraction(1, 20))
    assert [t["against"] for _, t in hits] == ["p0"]


def _pinned(repo: Path, tmp_path: Path) -> tuple[str, bytes]:
    v = chain(repo, tmp_path / "e", [(RUN_A, ALL, ALL), (RUN_B, ALL, ALL)])
    older = (repo / DEFAULT).read_bytes()
    first = track_evals(tmp_path / "e", RUN_A, step=0)
    sign_registry(repo, {"capability": first[:1], "safety": first[1:]}, v[1])  # re-baselined
    return "sha256:" + hashlib.sha256((repo / DEFAULT).read_bytes()).hexdigest(), older


def test_a_replayed_older_registry_is_refused_when_the_policy_pins_one(repo, tmp_path):
    from opentine.promotion.tracks import findings

    pin, older = _pinned(repo, tmp_path)
    out, _ = findings(_policy(track_registry=pin), repo, RUN_B, None)
    assert not out, out  # the pinned registry is in force: nothing to refuse
    (repo / DEFAULT).write_bytes(older)  # validly signed, but not the pinned one
    out, _ = findings(_policy(track_registry=pin), repo, RUN_B, None)
    assert [r["code"] for r in out] == ["promote.track-registry"]
    assert "mismatch" in out[0]["detail"]
    (repo / DEFAULT).unlink()  # deleting it does not switch the gate off either
    out, _ = findings(_policy(track_registry=pin), repo, RUN_B, None)
    assert [r["code"] for r in out] == ["promote.track-registry"]


@pytest.mark.parametrize("pin", ["", "sha256:XYZ", 7, "sha256:" + "0" * 63])
def test_a_malformed_registry_pin_is_a_bad_policy(pin):
    with pytest.raises(ValueError):
        _policy(track_registry=pin)


def test_a_registry_with_a_duplicate_key_or_a_bare_constant_is_invalid(repo, tmp_path):
    from opentine._track_registry import load

    chain(repo, tmp_path / "e", [(RUN_A, ALL, ALL)])
    path = repo / DEFAULT
    good = path.read_bytes()
    assert load(path, repo / ".tine")["status"] == "trusted"
    for bad in (b'{"baseline": null, ' + good[1:], b'{"x": NaN, ' + good[1:]):
        path.write_bytes(bad)  # another parser may keep the first value
        assert load(path, repo / ".tine")["status"] == "invalid"
