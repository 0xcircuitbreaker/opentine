"""0.92: reward function, verifier and environment conditions sealed with a segment's root."""

from __future__ import annotations

import pytest

from opentine import _rl_segment, _rl_verify
from opentine._ingest_policy import IngestError
from opentine.repository import _oplog, _tlog_note
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.test_084_rl_capture import T0, _fill, _key, _tine, make_repo

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

REWARD, VERIFIER = "sha256:" + "1" * 64, "sha256:" + "2" * 64


def _entries(repo) -> list[bytes]:
    return _tlog_note.verify_log(_oplog.log_root(repo.path), _oplog.ORIGIN)


def test_conditions_are_sealed_in_the_op_log_note(tmp_path, monkeypatch):
    repo = make_repo(tmp_path, monkeypatch)
    _fill(repo, batches=2, size=10)
    conditions = {"reward_fn_digest": REWARD, "verifier_digest": VERIFIER}
    row = _rl_segment.seal(repo, "rl", _key("runner"), at_ms=T0 + 99, conditions=conditions)
    assert row["conditions"] == conditions
    claim = {k: v for k, v in row.items() if k != "id"}
    assert _rl_segment.committed_in(_entries(repo), claim)
    swapped = {**claim, "conditions": {**conditions, "reward_fn_digest": VERIFIER}}
    assert not _rl_segment.committed_in(_entries(repo), swapped)  # swapped after the seal
    dropped = {k: v for k, v in claim.items() if k != "conditions"}
    assert not _rl_segment.committed_in(_entries(repo), dropped)  # removed after the seal
    assert _rl_verify.verify(repo, "rl")["ok"]
    for bad in ({}, {"reward": REWARD}, {"reward_fn_digest": "sha256:xyz"}):
        with pytest.raises(IngestError):
            _rl_segment.check_conditions(bad)


def test_a_segment_without_conditions_keeps_the_0_84_note(tmp_path, monkeypatch):
    repo = make_repo(tmp_path, monkeypatch)
    _fill(repo, batches=1, size=5)
    row = _rl_segment.seal(repo, "rl", _key("runner"), at_ms=T0 + 9)
    assert "conditions" not in row
    assert _rl_segment.note_text("rl", 0, row["root"], row["batches"][-1]).endswith(
        row["batches"][-1])  # fmt: skip


def test_cli_seal_hashes_condition_files(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path, monkeypatch)
    _fill(repo, batches=1, size=5)
    (tmp_path / "env.txt").write_bytes(b"system prompt variant B\n")
    code, body = _tine(capsys, "ingest", "seal", "--stream", "rl", "--key",
                       (tmp_path / "runner.key").as_posix(), "--reward-fn", REWARD,
                       "--env-conditions", "env.txt", "--repo", repo.path.as_posix(),
                       "--json")  # fmt: skip
    assert code == 0, body
    import hashlib

    want = "sha256:" + hashlib.sha256(b"system prompt variant B\n").hexdigest()
    assert body["segment"]["conditions"] == {"reward_fn_digest": REWARD,
                                             "env_conditions_digest": want}  # fmt: skip
