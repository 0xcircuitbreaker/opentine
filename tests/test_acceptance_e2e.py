"""0.97 acceptance, end to end over the CLI in one repository.

An incident is replayed with recorded boundaries served while new code runs live:
with the fix it passes, without it fails, and both runs pass ``--check-mixed``.
Seeded faults of every kind are injected under a seed a pinned signer committed.
A harness A/B record reproduces the same delta on three seeds, and a sandbox
export is imported onto the fixed run as containment evidence.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opentine import _experiment, cli
from opentine import schemas as _schemas
from opentine._mixed_replay import FAULT, SERVED
from opentine.core import Run
from opentine.repository import Repo
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.mixed_replay_helpers import FIXED, UNFIXED, chain_code, chain_source, incident
from tests.promote_helpers import fingerprint, key, write_key

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

FIX = Path(__file__).parent / "fixtures"
AT = "2026-11-20T10:00:00Z"
SEEDS = {"runner": "d7" * 32, "scorer": "d8" * 32, "optimizer": "07" * 32}
KINDS = ("timeout", "rate-limit", "partial", "schema-drift")


def _tine(capsys, *argv: str) -> tuple[int, str]:
    capsys.readouterr()
    try:
        cli.main(list(argv))
        code = 0
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else 1
    out = capsys.readouterr()
    return code, out.out if "--json" in argv else out.out + out.err


def _json(capsys, *argv: str) -> tuple[int, dict]:
    code, out = _tine(capsys, *argv, "--json")
    body = json.loads(out)
    if "error" not in body:
        assert _schemas.validate_output(body) == [], body
    return code, body


def _manifest(path: Path, seeds: list[int]) -> str:
    draft = {"convention": _experiment.CONVENTION, "experiment": "e2e", "seeds": seeds,
             "hypothesis": "h", "code_digest": "sha256:" + "a" * 64, "container_digest": None,
             "model": {"id": "m", "version": "1"}, "sampling": {}, "data": [],
             "compute": {"usd": None, "gpu_hours": None, "tokens": None}, "results": [],
             "conclusion": "c", "created_at": AT}  # fmt: skip
    signed = _experiment.sign(draft, key(SEEDS["runner"]), at=AT)
    path.write_bytes(_experiment.dump(signed))
    return path.name


@pytest.fixture
def ws(tmp_path, monkeypatch):
    for name in ("OPENTINE_OUTPUT", "OPENTINE_FORMAT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(cli, "RUNS_DIR", tmp_path / ".tine_runs")
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / ".tine")
    roles = {r: [fingerprint(SEEDS[r])] for r in SEEDS}
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path)
    for who, seed in SEEDS.items():
        write_key(tmp_path / f"{who}.key", seed)
    incident(tmp_path / "source.tine")
    return tmp_path


def test_release_acceptance_end_to_end(ws, capsys):
    serve = ("--serve-recorded", "model,tool:prices")
    # 1. The incident replays with the fix and passes; without the fix it fails.
    code, fixed = _json(capsys, "replay", "source.tine", *serve, "--live", f"code:{FIXED}",
                        "--save", "fixed.tine")  # fmt: skip
    assert (code, fixed["status"], fixed["served"]) == (0, "completed", 3), fixed
    code, unfixed = _json(capsys, "replay", "source.tine", *serve, "--live", f"code:{UNFIXED}",
                          "--save", "unfixed.tine")  # fmt: skip
    assert (code, unfixed["status"]) == (1, "failed"), unfixed
    for name in ("fixed.tine", "unfixed.tine"):
        code, verdict = _json(capsys, "replay", name, "--check-mixed", "source.tine")
        assert (code, verdict["problems"]) == (0, []), verdict
    # 2. A mixed run is a new run; served steps name their source step in `tine show`.
    mixed, source = Run.load(ws / "fixed.tine"), Run.load(ws / "source.tine")
    assert mixed.id != source.id and "replay" not in mixed.metadata
    source_oids = {s.id for s in source.steps}
    served = [s.tool_info[SERVED]["source_step"] for s in mixed.steps if SERVED in s.tool_info]
    assert len(served) == 3 and set(served) <= source_oids
    code, out = _tine(capsys, "show", "fixed.tine")
    assert code == 0 and out.count("served from") == 3
    assert all(oid[:12] in out for oid in served)
    # 3. Every fault kind, seeded by a pinned signer's manifest, is recorded and re-checked.
    chain_source(ws / "chain.tine", 24)
    chain_code(ws / "chain.py", 24)
    specs = [a for k in KINDS for a in ("--inject", f"{k}@tool:lookup~0.3")]
    manifest = _manifest(ws / "seeds.json", [7])
    code, out = _tine(capsys, "replay", "chain.tine", "--serve-recorded", "tool:lookup",
                      "--live", "code:chain.py", *specs, "--seed-manifest", manifest,
                      "--save", "faults.tine")  # fmt: skip
    assert code in (0, 1), out
    faulted = Run.load(ws / "faults.tine")
    kinds = {s.tool_info[FAULT]["kind"] for s in faulted.steps if FAULT in s.tool_info}
    assert kinds == set(KINDS), kinds  # seed 7 is fixed, so this is deterministic
    code, verdict = _json(capsys, "replay", "faults.tine", "--check-mixed", "chain.tine")
    assert (code, verdict["problems"]) == (0, []), verdict
    # 4. The harness A/B record gives the same delta on all three committed seeds.
    harness = [
        f"{(FIX / 'harness_ab' / n).as_posix()}:score" for n in ("old_harness.py", "new_harness.py")
    ]
    eval_file = (FIX / "harness_ab" / "eval.json").as_posix()
    code, body = _json(capsys, "study", "experiment", "ab", "--harness", *harness, "--eval",
                       eval_file,
                       "--key", "scorer.key", "--repo", ".tine", "--out", "ab.json",
                       "--at", AT)  # fmt: skip
    assert code == 0, body
    rows = body["record"]["rows"]
    assert len(rows) == 3 and len({r["delta"] for r in rows}) == 1
    code, checked = _json(capsys, "study", "experiment", "check", "ab.json", "--repo", ".tine",
                          "--eval", eval_file, "--harness", *harness)  # fmt: skip
    assert code == 0 and checked["ok"], checked
    # 5. A sandbox export becomes containment evidence on the fixed run.
    stored = Repo.open(ws / ".tine").put_run(mixed).run_id
    export = (FIX / "sandbox_violations" / "srt.jsonl").read_bytes()
    (ws / "srt.jsonl").write_bytes(export.replace(b'"fixture-run"', json.dumps(mixed.id).encode()))
    code, body = _json(capsys, "safety", "containment", "import-violations", stored, "--format",
                       "srt",
                       "srt.jsonl", "--key", "runner.key", "--at", AT,
                       "--repo", ".tine")  # fmt: skip
    assert code == 0 and body["violations"] == 2, body
    code, seen = _json(capsys, "safety", "containment", "violations", stored, "--repo", ".tine")
    assert code == 0 and seen["ok"] and len(seen["violations"]) == 2, seen
