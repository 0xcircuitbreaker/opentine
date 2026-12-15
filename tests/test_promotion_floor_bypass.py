"""The promotion floor holds on every path that moves ``promotions/*`` (RSI-3).

``Repo.update_ref`` / ``Repo.update_refs`` (any spelling of the ref), a signed
gate pointed at another ``--repo``, a dangling ``.tine/promotion.toml`` symlink
and a failing signed evaluation under ``min_scores`` all refuse.
"""

from __future__ import annotations

import os

import pytest

from opentine import _integrity
from opentine import _promotion_require as floor
from tests.promote_helpers import EVALER, RUN_B, key
from tests.test_promote import Room, _codes, _good
from tests.test_promotion_require import _ref_promote, _repo

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
ADMIT = '[require]\nadmission = ["promote"]\n'


@pytest.mark.parametrize("ref", ["promotions/prod", "refs/promotions/prod"])
def test_update_ref_cannot_move_a_promotion_below_the_floor(tmp_path, monkeypatch, ref):
    store, run = _repo(tmp_path, monkeypatch, ADMIT)
    with pytest.raises(ValueError, match="promote.not-admitted"):
        store.update_ref(ref, run)
    assert store.read_ref("promotions/prod") is None


def test_update_refs_cannot_move_a_promotion_below_the_floor(tmp_path, monkeypatch):
    store, run = _repo(tmp_path, monkeypatch, ADMIT)
    with pytest.raises(ValueError, match="promote.not-admitted"):
        store.update_refs([("heads/x", run, None), ("promotions/p2", run, None)])
    assert store.read_ref("promotions/p2") is None and store.read_ref("heads/x") is None


def test_update_ref_without_a_floor_still_moves_a_promotion(tmp_path, monkeypatch):
    store, run = _repo(tmp_path, monkeypatch, None)
    store.update_ref("promotions/prod", run)
    assert store.read_ref("promotions/prod") == run


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_a_dangling_floor_symlink_refuses(tmp_path, monkeypatch, capsys):
    store, run = _repo(tmp_path, monkeypatch, None)
    (store.path / floor.FILE_NAME).symlink_to(tmp_path / "nowhere.toml")
    code, _, out = _ref_promote(capsys, run)
    assert code != 0 and "dangling" in out
    assert store.read_ref("promotions/prod") is None


def test_the_floor_file_is_a_control_file():
    assert _integrity.matches(
        next(g for g in _integrity.CONTROL if "promotion" in g), ".tine/promotion.toml"
    )


def test_a_failing_signed_eval_does_not_meet_min_scores(tmp_path, monkeypatch, capsys):
    from tests.promote_helpers import fingerprint

    text = (
        f'[require]\nsigned_evals = true\neval_signers = ["{fingerprint(EVALER)}"]\n'
        "min_scores = { acc = 0.9 }\n"
    )
    store, run = _repo(tmp_path, monkeypatch, text)
    store.attest(run, {"kind": "evaluation", "scores": {"acc": 0.0}}, signer="evaler",
                 key=key(EVALER), algorithm="ed25519")  # fmt: skip
    code, _, out = _ref_promote(capsys, run)
    assert code != 0 and "promote.untrusted-eval" in out
    signed = store.attest(run, {"kind": "evaluation", "scores": {"acc": 0.95}}, signer="evaler",
                          key=key(EVALER), algorithm="ed25519")  # fmt: skip
    code, row, _ = _ref_promote(capsys, run)
    assert code == 0 and row["evidence"]["signed_evals"] == [signed]


@pytest.mark.parametrize("text", ['min_scores = { acc = "x" }\n', "min_scores = 3\n"])
def test_a_malformed_min_scores_is_refused(text):
    with pytest.raises(ValueError, match="min_scores"):
        floor.parse(f"[require]\n{text}".encode())


def test_min_scores_without_signed_evals_is_refused():
    with pytest.raises(ValueError, match="needs signed_evals"):
        floor.parse(b"[require]\nmin_scores = { acc = 0.5 }\n")


def test_a_signed_gate_cannot_drop_the_floor_by_pointing_repo_elsewhere(
    tmp_path, monkeypatch, capsys
):
    base = tmp_path / "r"
    base.mkdir()
    monkeypatch.chdir(base)
    monkeypatch.setenv("XDG_CONFIG_HOME", (tmp_path / "config").as_posix())
    from opentine.repository import Repo

    Repo.init(base)
    (base / ".tine" / floor.FILE_NAME).write_text("[require]\nmin_n = 41\n", "utf-8")
    room = Room(base)
    room.state = base / ".tine" / "promotion"  # the real repository's labels
    (tmp_path / "empty").mkdir()  # not inside the repository
    args = _good(room, capsys)
    try:
        code, row = room.promote(capsys, RUN_B, *args, "--repo", (tmp_path / "empty").as_posix())
    except SystemExit as exc:
        code, row = int(exc.code or 0), {}
    assert code != 0 and "promote.n-below-minimum" not in str(row), row
    code, row = room.promote(capsys, RUN_B, *args)  # --repo is the repository: floor holds
    assert code == 1 and "promote.n-below-minimum" in _codes(row)
