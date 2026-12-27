"""0.98: ``tine lineage import|checkpoint|resume-check`` against edited, swapped, wrong-run
and duplicate imports, over committed fixture run directories only."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from opentine import _containment_records as records
from opentine import _lineage_checkpoint as ckpt
from opentine import cli
from opentine import schemas as _schemas
from opentine._lineage import read_folder
from opentine._lineage_selection import opened, positions
from opentine.repository import Repo
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.promote_helpers import fingerprint, key, write_key
from tests.test_sandbox_violations import _run

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

FIX = Path(__file__).parent / "fixtures" / "optimizers"
AT = "2027-05-01T09:00:00Z"
SEEDS = {"loop": "c6" * 32, "optimizer": "06" * 32, "stranger": "56" * 32}
DIRS = {"gepa": "gepa", "dspy": "dspy-mipro"}
#: one score per adapter's fixture, as the file spells it
SCORE = {"gepa": ("run_log.json", "0.75,"), "dspy": ("trial_logs.json", "58.5")}


@pytest.fixture
def world(tmp_path, monkeypatch, isolated_trust_config):  # noqa: F811
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    text = f'version = 1\n[roles]\noptimizer = ["{fingerprint(SEEDS["optimizer"])}"]\n'
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path)
    for who, seed in SEEDS.items():
        write_key(tmp_path / f"{who}.key", seed)
    for name in DIRS.values():
        shutil.copytree(FIX / name, tmp_path / name)
    return repo, _run(repo, "run-a"), _run(repo, "run-b")


def _tine(capsys, *argv: str) -> tuple[int, dict]:
    code = 0
    try:
        cli.main([*argv, "--repo", "r", "--json"])
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else 1
    out = capsys.readouterr().out
    body = json.loads(out) if out.strip().startswith("{") else {}
    if body and "error" not in body:
        assert _schemas.validate_output(body) == [], body
    return code, body


def _do(capsys, verb: str, adapter: str, run: str, who: str = "loop", path: str = "",
        *extra: str) -> tuple[int, dict]:  # fmt: skip
    keyed = () if verb == "resume-check" else ("--key", f"{who}.key", "--at", AT)
    return _tine(capsys, "lineage", verb, "--from", adapter, path or DIRS[adapter], "--run", run,
                 *keyed, *extra)  # fmt: skip


def _codes(body: dict) -> set[str]:
    return {f["code"] for f in body.get("findings", [])}


def _edit_score(adapter: str) -> None:
    name, needle = SCORE[adapter]
    path = Path(DIRS[adapter]) / name
    raw = path.read_bytes()
    assert raw.count(needle.encode()) >= 1
    path.write_bytes(raw.replace(needle.encode(), needle.replace("5", "9", 1).encode(), 1))


@pytest.mark.parametrize("adapter", sorted(DIRS))
def test_import_round_trips_to_variants_a_selection_and_a_held_record(world, capsys, adapter):
    repo, run, _ = world
    code, body = _do(capsys, "import", adapter, run)
    assert code == 0 and body["ok"] and not body["duplicate"] and body["experimental"]
    files = read_folder(Path("r/.tine/lineage"))
    sel = [r for r in opened(files) if r["id"] == body["selection"]]
    assert len(sel) == 1 and sel[0]["signer"] == fingerprint(SEEDS["loop"])
    claim = sel[0]["claim"]
    assert claim["selection_run"] == run
    segment = claim["rejects_segment"]["count"] if claim["rejects_segment"] else 0
    assert len(claim["candidates"]) + segment == body["candidates"]
    assert sum(1 for p in files if p.startswith("variants/")) == body["variants"]
    held = records.held(repo, "lineage-import:")
    assert [r["claim"]["selection"] for _, r in held] == [body["selection"]]
    assert held[0][1]["signed"] and held[0][1]["claim"]["experimental"] is True
    for row in held[0][1]["claim"]["candidates"]:  # optimizer scores are not signed evals
        code, check = _tine(capsys, "lineage", "check", row["variant"])
        expected = {"lineage.evidence-missing"} if row["parents"] else set()
        assert {f["code"] for f in check["findings"]} == expected and code == int(bool(expected))
    assert _tine(capsys, "repo", "hold", "release", f"lineage-import:{run}")[0] != 0


def test_gepa_rejects_without_content_are_a_merkle_segment(world, capsys):
    _, run, _ = world
    _, body = _do(capsys, "import", "gepa", run)
    claim = next(r for r in opened(read_folder(Path("r/.tine/lineage")))
                 if r["id"] == body["selection"])["claim"]  # fmt: skip
    assert claim["rejects_segment"]["count"] == 2 and body["rejected"] == 2
    assert {c["verdict"] for c in claim["candidates"]} == {"accepted"}


def test_duplicate_import_is_a_no_op(world, capsys):
    repo, run, _ = world
    _, first = _do(capsys, "import", "dspy", run)
    before = (sorted(Path("r/.tine/lineage").rglob("*.json")), positions(Path("r/.tine")))
    stored = len(records.scan(repo, ("opentine.lineage.import",)))
    code, again = _do(capsys, "import", "dspy", run)
    assert code == 0 and again["duplicate"] and again["import"] == first["import"]
    assert (sorted(Path("r/.tine/lineage").rglob("*.json")), positions(Path("r/.tine"))) == before
    assert len(records.scan(repo, ("opentine.lineage.import",))) == stored == 1


def test_the_same_state_under_another_run_is_refused(world, capsys):
    _, run, other = world
    assert _do(capsys, "import", "gepa", run)[0] == 0
    code, body = _do(capsys, "import", "gepa", other)
    assert code == 1 and _codes(body) == {"lineage.import-duplicate"}


@pytest.mark.parametrize("adapter", sorted(DIRS))
def test_an_edited_score_is_refused_by_resume_check_and_import(world, capsys, adapter):
    _, run, _ = world
    code, taken = _do(capsys, "checkpoint", adapter, run)
    assert code == 0 and taken["seq"] == 1 and taken["previous"] is None
    assert _do(capsys, "resume-check", adapter, run)[0] == 0
    _edit_score(adapter)
    code, body = _do(capsys, "resume-check", adapter, run)
    assert code == 1 and _codes(body) == {"resume.file-altered"}
    assert body["checkpoint"] == taken["checkpoint"]
    code, refused = _do(capsys, "import", adapter, run)
    assert code == 1 and _codes(refused) == {"resume.file-altered"}
    assert not Path("r/.tine/lineage/selections").exists()


def test_an_edited_score_after_import_is_an_import_conflict(world, capsys):
    _, run, _ = world
    assert _do(capsys, "import", "dspy", run)[0] == 0
    _edit_score("dspy")
    code, body = _do(capsys, "import", "dspy", run)
    assert code == 1 and _codes(body) == {"lineage.import-conflict"}


def test_a_swapped_candidate_is_refused(world, capsys):
    _, run, other = world
    assert _do(capsys, "checkpoint", "gepa", run)[0] == 0
    assert _do(capsys, "import", "gepa", other)[0] == 0
    path = Path("gepa/candidates.json")
    pool = json.loads(path.read_bytes())
    pool[1], pool[2] = pool[2], pool[1]
    path.write_bytes((json.dumps(pool, indent=2) + "\n").encode("utf-8"))
    code, body = _do(capsys, "resume-check", "gepa", run)
    assert code == 1 and _codes(body) == {"resume.file-altered"}
    assert _codes(_do(capsys, "import", "gepa", run)[1]) == {"resume.file-altered"}
    assert _codes(_do(capsys, "import", "gepa", other)[1]) == {"lineage.import-conflict"}


def test_a_directory_of_another_run_is_refused(world, capsys):
    _, run, _ = world
    assert _do(capsys, "checkpoint", "gepa", run)[0] == 0
    code, body = _do(capsys, "import", "dspy", run, "loop", "dspy-mipro")
    assert code == 1 and "resume.wrong-run" in _codes(body)
    assert "resume.adapter-mismatch" in _codes(body)
    code, body = _do(capsys, "resume-check", "gepa", run, "loop", "dspy-mipro")
    assert code == 1 and "resume.file-missing" in _codes(body)
    code, body = _do(capsys, "checkpoint", "dspy", run, "loop", "dspy-mipro")
    assert code == 1 and _codes(body) == {"resume.wrong-run"}


def test_resume_check_fails_closed_without_a_checkpoint(world, capsys):
    _, run, _ = world
    code, body = _do(capsys, "resume-check", "gepa", run)
    assert code == 1 and _codes(body) == {"resume.no-checkpoint"} and body["checkpoint"] is None


def test_restoring_an_older_checkpointed_state_is_refused(world, capsys):
    _, run, _ = world
    old = Path("gepa/run_log.json").read_bytes()
    assert _do(capsys, "checkpoint", "gepa", run)[0] == 0
    log = json.loads(old)
    log.append({"i": 5, "selected_program_candidate": 2, "subsample_scores": [0.5],
                "new_subsample_scores": [0.25]})  # fmt: skip
    Path("gepa/run_log.json").write_bytes((json.dumps(log) + "\n").encode("utf-8"))
    code, second = _do(capsys, "checkpoint", "gepa", run)
    assert code == 0 and second["seq"] == 2 and second["previous"] is not None
    Path("gepa/run_log.json").write_bytes(old)  # roll back to the first checkpoint
    code, body = _do(capsys, "resume-check", "gepa", run, "loop", "", "--checkpoint",
                     second["previous"])  # fmt: skip
    assert code == 1 and _codes(body) == {"resume.not-head", "resume.file-altered"}


def test_another_key_cannot_extend_or_fork_the_chain(world, capsys):
    repo, run, _ = world
    _, first = _do(capsys, "checkpoint", "gepa", run)
    code, body = _do(capsys, "checkpoint", "gepa", run, "stranger")
    assert code == 1 and _codes(body) == {"resume.chain-broken"}
    claim = dict(repo.get(first["checkpoint"]).payload()["claim"])
    records.record(repo, run, claim | {"label": "forged"}, key(SEEDS["stranger"]),
                   ckpt.HOLD + run)  # a second root, signed by another key  # fmt: skip
    code, body = _do(capsys, "resume-check", "gepa", run)
    assert code == 1 and _codes(body) == {"resume.checkpoint-fork"}


def test_a_chain_extended_by_another_key_is_broken(world, capsys):
    repo, run, _ = world
    _, first = _do(capsys, "checkpoint", "gepa", run)
    claim = dict(repo.get(first["checkpoint"]).payload()["claim"])
    records.record(repo, run, claim | {"seq": 2, "previous": first["checkpoint"]},
                   key(SEEDS["stranger"]), ckpt.HOLD + run)  # fmt: skip
    code, body = _do(capsys, "resume-check", "gepa", run)
    assert code == 1 and _codes(body) == {"resume.chain-broken"}
    code, body = _do(capsys, "resume-check", "gepa", run, "loop", "", "--signer",
                     fingerprint(SEEDS["loop"]))  # fmt: skip
    assert "resume.signer-mismatch" in _codes(body)


def test_an_optimizer_key_signs_no_checkpoint_or_import(world, capsys):
    _, run, _ = world
    code, body = _do(capsys, "checkpoint", "gepa", run, "optimizer")
    assert code == 1 and _codes(body) == {"lineage.optimizer-signer"}
    code, body = _do(capsys, "import", "gepa", run, "optimizer")
    assert code == 1 and _codes(body) == {"lineage.optimizer-signer"}


def test_an_unknown_run_or_adapter_is_an_error(world, capsys):
    _, run, _ = world
    code, body = _do(capsys, "import", "gepa", "run:sha256:" + "0" * 64)
    assert code == 1 and "is not in this repository" in body["error"]["message"]
    code, body = _tine(capsys, "lineage", "import", "--from", "nope", "gepa", "--run", run,
                       "--key", "loop.key")  # fmt: skip
    assert code == 1 and "no adapter 'nope'" in body["error"]["message"]


def test_a_deleted_state_file_is_a_finding_not_a_pass(world, capsys):
    _, run, _ = world
    assert _do(capsys, "checkpoint", "gepa", run)[0] == 0
    Path("gepa/gepa_state.bin").unlink()
    code, body = _do(capsys, "resume-check", "gepa", run)
    assert code == 1 and _codes(body) == {"resume.file-missing"}
    for name in ("candidates.json", "run_log.json"):
        Path("gepa", name).unlink()
    code, body = _do(capsys, "resume-check", "gepa", run)
    assert code == 1 and _codes(body) == {"resume.file-missing", "resume.unreadable"}
