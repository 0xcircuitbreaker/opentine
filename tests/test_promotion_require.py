"""RSI-3 / T11: the repository's promotion floor, ``.tine/promotion.toml`` ``[require]``.

No file, no floor (backward compatible). A floor refuses zero evidence, cannot
be loosened by a ``--policy`` file or flags, and ``promote --json`` lists the
evidence each promotion used.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opentine import Run, StepKind, cli
from opentine import _promotion_require as floor
from opentine.promotion.checks import load_policy
from opentine.repository import Repo
from tests.promote_helpers import APPROVER, EVALER, RUN_B, fingerprint, key, policy
from tests.test_promote import Room, _codes, _good

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
BAD = ["0", "false", "-1", "1.5", '"3"']


@pytest.mark.parametrize("name", ["min_n", "min_approvals"])
@pytest.mark.parametrize("value", BAD)
def test_a_floor_count_of_zero_false_or_negative_is_refused(name, value):
    with pytest.raises(ValueError, match=f"{name} must be a positive integer"):
        floor.parse(f"[require]\n{name} = {value}\n".encode())


@pytest.mark.parametrize("name", ["min_n", "min_approvals"])
@pytest.mark.parametrize("value", BAD)
def test_a_policy_file_count_of_zero_false_or_negative_is_refused(tmp_path, name, value):
    path = policy(tmp_path)
    text = path.read_text("utf-8").replace(f"{name} = ", f"{name} = {value}\n#", 1)
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=f"{name} must be a positive integer"):
        load_policy(path)


@pytest.mark.parametrize("text", [
    "[require]\nsigned_evals = false\n", "[require]\nsigned_evals = true\n",
    "[require]\nmin_m = 3\n", "[other]\nmin_n = 3\n", "[require]\nadmission = \"promote\"\n",
    "[require]\neval_signers = \"sha256:00\"\n", "require = 3\n", "[require\n",
])  # fmt: skip
def test_a_floor_that_could_weaken_or_is_unreadable_is_refused(text):
    with pytest.raises(ValueError):
        floor.parse(text.encode())


def _repo(tmp_path, monkeypatch, text: str | None) -> tuple[Repo, str]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    store = Repo.init(tmp_path)
    if text is not None:
        (store.path / floor.FILE_NAME).write_text(text, encoding="utf-8")
    run = Run(id="r1", model_info="m")
    run.add_step(StepKind.model, {"text": "a"}, {"text": "ok"})
    return store, store.put_run(run).run_id


def _ref_promote(capsys, run: str) -> tuple[int, dict, str]:
    try:
        cli.main(["promote", run, "--name", "prod", "--json"])
        code = 0
    except SystemExit as exc:
        code = int(exc.code or 0)
    captured = capsys.readouterr()
    out = captured.out.strip()
    return code, json.loads(out) if out.startswith("{") else {}, captured.out + captured.err


def test_without_a_floor_a_ref_promotion_still_works_and_says_so(tmp_path, monkeypatch, capsys):
    store, run = _repo(tmp_path, monkeypatch, None)
    code, row, _ = _ref_promote(capsys, run)
    assert code == 0 and store.read_ref("promotions/prod") == run
    assert row["evidence"] == {"policy_sha256": None, "admission": [], "signed_evals": []}


def test_a_self_scored_unsigned_eval_cannot_promote_under_signed_evals(
    tmp_path, monkeypatch, capsys
):
    text = f'[require]\nsigned_evals = true\neval_signers = ["{fingerprint(EVALER)}"]\n'
    store, run = _repo(tmp_path, monkeypatch, text)
    store.attest(run, {"kind": "evaluation", "scores": {"acc": 1.0}}, signer="self")
    other = "11" * 32  # signed, but by a key the floor does not list
    store.attest(run, {"kind": "evaluation", "scores": {"acc": 1.0}}, signer="agent",
                 key=key(other), algorithm="ed25519")  # fmt: skip
    code, _, text_out = _ref_promote(capsys, run)
    assert code != 0 and "promote.untrusted-eval" in text_out
    assert store.read_ref("promotions/prod") is None
    signed = store.attest(run, {"kind": "evaluation", "scores": {"acc": 1.0}}, signer="evaler",
                          key=key(EVALER), algorithm="ed25519")  # fmt: skip
    code, row, _ = _ref_promote(capsys, run)
    assert code == 0 and row["evidence"]["signed_evals"] == [signed]
    assert row["evidence"]["policy_sha256"]


def test_a_floor_count_or_admission_refuses_a_bare_ref_move(tmp_path, monkeypatch, capsys):
    text = '[require]\nmin_n = 1\nmin_approvals = 1\nadmission = ["promote"]\n'
    store, run = _repo(tmp_path, monkeypatch, text)
    code, _, out = _ref_promote(capsys, run)
    assert code != 0
    for name in ("n-below-minimum", "missing-approver", "not-admitted"):
        assert f"promote.{name}" in out
    with pytest.raises(ValueError, match="promote.not-admitted"):
        store.promote(run, "prod")  # the Python API (and MCP promote_run) too


def test_a_malformed_floor_refuses_instead_of_failing_open(tmp_path, monkeypatch, capsys):
    store, run = _repo(tmp_path, monkeypatch, "[require]\nmin_n = 0\n")
    code, _, out = _ref_promote(capsys, run)
    assert code != 0 and "min_n must be a positive integer" in out


@pytest.fixture
def room(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", (tmp_path / "config").as_posix())
    Repo.init(tmp_path)
    return Room(tmp_path)


def _floor(room: Room, text: str) -> None:
    (room.base / ".tine" / floor.FILE_NAME).write_text(text, encoding="utf-8")


def test_a_policy_file_cannot_lower_the_floor_min_n(room, capsys):
    _floor(room, "[require]\nmin_n = 41\n")
    code, row = room.promote(capsys, RUN_B, *_good(room, capsys))  # 40 items, policy min_n 30
    assert code == 1 and "promote.n-below-minimum" in _codes(row)


def test_a_policy_file_cannot_lower_the_floor_min_approvals(room, capsys):
    _floor(room, "[require]\nmin_approvals = 2\n")
    code, row = room.promote(capsys, RUN_B, *_good(room, capsys))  # one approval
    assert code == 1 and "promote.missing-approver" in _codes(row)


def test_a_floor_admission_holds_without_the_flag(room, capsys):
    _floor(room, '[require]\nadmission = ["promote"]\n')
    code, row = room.promote(capsys, RUN_B, *_good(room, capsys))
    assert code == 1 and _codes(row) == {"promote.not-admitted"}


def test_a_policy_cannot_trust_eval_signers_the_floor_does_not(room, capsys):
    _floor(room, '[require]\nsigned_evals = true\neval_signers = ["sha256:' + "0" * 64 + '"]\n')
    code, row = room.promote(capsys, RUN_B, *_good(room, capsys))
    assert code == 1 and _codes(row) == {"promote.untrusted-eval"}


def test_a_signed_promotion_lists_the_evidence_it_used(room, capsys):
    _floor(
        room,
        f'[require]\nmin_n = 30\nsigned_evals = true\neval_signers = ["{fingerprint(EVALER)}"]\n',
    )
    code, row = room.promote(capsys, RUN_B, *_good(room, capsys))
    assert code == 0, row.get("refusals")
    evidence = row["evidence"]
    assert evidence["policy_sha256"] and evidence["min_n"] == 30 and evidence["admission"] == []
    assert sum(uri.startswith("eval:") for uri in evidence["inputs"]) == 4
    assert any(uri.startswith("approval:") for uri in evidence["inputs"])


def test_no_floor_leaves_the_signed_gate_as_it_was(room, capsys):
    code, row = room.promote(capsys, RUN_B, *_good(room, capsys))
    assert code == 0 and row["evidence"]["policy_sha256"] is None
    assert Path(room.base / ".tine" / floor.FILE_NAME).exists() is False


def _signed_eval(store: Repo, run: str) -> None:
    store.attest(run, {"kind": "evaluation", "scores": {"acc": 1.0}}, signer="ci",
                 key=key(EVALER), algorithm="ed25519")  # fmt: skip


def test_a_revoked_eval_signer_no_longer_counts(tmp_path, monkeypatch, capsys):
    text = f'[require]\nsigned_evals = true\neval_signers = ["{fingerprint(EVALER)}"]\n'
    store, run = _repo(tmp_path, monkeypatch, text)
    _signed_eval(store, run)
    assert _ref_promote(capsys, run)[0] == 0
    cli.main(["key", "revoke", fingerprint(EVALER)])
    capsys.readouterr()
    code, _, said = _ref_promote(capsys, run)
    assert code != 0 and "promote.untrusted-eval" in said


@pytest.mark.parametrize("who, refused", [(EVALER, "promote.untrusted-eval"),
                                          (APPROVER, "promote.missing-approver")])  # fmt: skip
def test_the_gate_drops_a_revoked_signer(tmp_path, monkeypatch, capsys, who, refused):
    monkeypatch.setenv("XDG_CONFIG_HOME", (tmp_path / "config").as_posix())
    room = Room(tmp_path)
    evidence = _good(room, capsys)
    cli.main(["key", "revoke", fingerprint(who)])
    capsys.readouterr()
    code, row = room.promote(capsys, RUN_B, *evidence)
    assert code != 0 and refused in _codes(row)


def test_a_revoked_key_holds_no_pinned_role(tmp_path, monkeypatch, capsys):
    from opentine._key_roles_pin import granting
    from tests.key_roles_helpers import pin_roles

    store, _ = _repo(tmp_path, monkeypatch, None)
    roles = f'version = 1\n[roles]\npolicy = ["{fingerprint(EVALER)}", "{fingerprint(APPROVER)}"]\n'
    (store.path / "key-roles.toml").write_text(roles, encoding="utf-8")
    pin_roles(store.path)
    assert granting(store.path, "policy")[0] == {fingerprint(EVALER), fingerprint(APPROVER)}
    cli.main(["key", "revoke", fingerprint(EVALER)])
    assert granting(store.path, "policy")[0] == {fingerprint(APPROVER)}
    cli.main(["key", "revoke", fingerprint(APPROVER)])
    keys, why = granting(store.path, "policy")
    assert keys == set() and "withdrawn" in why
