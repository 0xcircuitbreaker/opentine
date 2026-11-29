"""0.97: ``tine replay --serve-recorded ... --live code:PATH`` over the CLI.

Every ``--json`` output here is schema-checked by ``tests/_schema_guard.py``.
"""

from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _experiment, cli
from opentine._mixed_replay import SERVED
from opentine._signing_pins import key_fingerprint
from opentine.core import Run, StepKind
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.mixed_replay_helpers import FIXED, UNFIXED, chain_code, chain_source, incident, rebuild

AUTHOR = Ed25519PrivateKey.from_private_bytes(b"\x41" * 32)
AT = "2026-11-20T10:00:00Z"
SERVE = "model,tool:prices"


@pytest.fixture
def ws(tmp_path, monkeypatch):
    for name in ("OPENTINE_OUTPUT", "OPENTINE_FORMAT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(cli, "RUNS_DIR", tmp_path / ".tine_runs")
    monkeypatch.chdir(tmp_path)
    incident(tmp_path / "source.tine")
    return tmp_path


def _tine(capsys, *argv: str) -> tuple[int, str]:
    capsys.readouterr()
    try:
        cli.main(list(argv))
        code = 0
    except SystemExit as exc:
        code = int(exc.code or 0)
    captured = capsys.readouterr()
    return code, captured.out if "--json" in argv else captured.out + captured.err


def _json(capsys, *argv: str) -> tuple[int, dict]:
    code, out = _tine(capsys, *argv, "--json")
    return code, json.loads(out)


def test_acceptance_the_incident_passes_with_the_fix_and_fails_without(ws, capsys):
    code, fixed = _json(capsys, "replay", "source.tine", "--serve-recorded", SERVE,
                        "--live", f"code:{FIXED}", "--save", "fixed.tine")  # fmt: skip
    assert code == 0 and fixed["status"] == "completed" and fixed["served"] == 3
    code, unfixed = _json(capsys, "replay", "source.tine", "--serve-recorded", SERVE,
                          "--live", f"code:{UNFIXED}", "--save", "unfixed.tine")  # fmt: skip
    assert code == 1 and unfixed["status"] == "failed"  # written, and the exit says it failed
    for name in ("fixed.tine", "unfixed.tine"):
        code, verdict = _json(capsys, "replay", name, "--check-mixed", "source.tine")
        assert (code, verdict["ok"], verdict["problems"]) == (0, True, [])


def test_show_flags_served_steps_and_names_the_source(ws, capsys):
    _tine(capsys, "replay", "source.tine", "--serve-recorded", SERVE, "--live", f"code:{FIXED}",
          "--save", "m.tine")  # fmt: skip
    mixed = Run.load(ws / "m.tine")
    code, out = _tine(capsys, "show", "m.tine")
    assert code == 0
    assert out.count("served from") == 3
    for step in mixed.steps:
        if SERVED in step.tool_info:
            assert step.tool_info[SERVED]["source_step"][:12] in out
    assert "Mixed run of" in out and "Not a replay" in out
    code, shown = _json(capsys, "show", "m.tine")
    assert sum(SERVED in s["tool"] for s in shown["steps"]) == 3


def test_an_unmatched_request_writes_nothing(ws, capsys):
    code_path = ws / "near.py"
    code_path.write_bytes(FIXED.read_bytes().replace(b"total the cart", b"total the carts"))
    code, out = _tine(capsys, "replay", "source.tine", "--serve-recorded", SERVE,
                      "--live", f"code:{code_path}", "--save", "m.tine")  # fmt: skip
    assert code == 1 and "never falls back" in out
    assert not (ws / "m.tine").exists() and not (ws / ".tine_runs").exists()


def test_mixed_flags_refuse_replay_verification_flags(ws, capsys):
    base = ("replay", "source.tine", "--serve-recorded", SERVE, "--live", f"code:{FIXED}")
    for extra in (("--verify",), ("--from-step", "1"), ("--compare",), ("--inspect",)):
        code, out = _tine(capsys, *base, *extra)
        assert code == 1 and "no effect with a mixed replay" in out.replace("\n", " "), extra
    code, out = _tine(capsys, "replay", "source.tine", "--serve-recorded", SERVE)
    assert code == 1 and "--live code:PATH" in out
    code, out = _tine(capsys, *base, "--seed", "3")
    assert code == 1 and "no effect without --inject" in out
    code, out = _tine(capsys, *base, "--inject", "timeout@tool:prices")
    assert code == 1 and "committed seed" in out
    assert not (ws / ".tine_runs").exists()


def test_check_mixed_fails_on_a_forged_claim_and_a_missing_source(ws, capsys):
    _tine(capsys, "replay", "source.tine", "--serve-recorded", SERVE, "--live", f"code:{FIXED}",
          "--save", "m.tine")  # fmt: skip
    forged = rebuild(
        Run.load(ws / "m.tine"),
        lambda i, f: {**f, "outputs": {"prices": "9,9"}} if f["kind"] == StepKind.tool else f,
    )
    forged.save(ws / "forged.tine")
    code, out = _tine(capsys, "replay", "forged.tine", "--check-mixed", "source.tine")
    assert code == 1 and "response is not source step" in out
    code, out = _tine(capsys, "replay", "m.tine", "--check-mixed", "nowhere.tine")
    assert code == 1 and "not available" in out


def _manifest(path, seeds):
    sha = "sha256:" + "a" * 64
    draft = {"convention": _experiment.CONVENTION, "experiment": "faults", "seeds": seeds,
             "hypothesis": "h", "code_digest": sha, "container_digest": None,
             "model": {"id": "m", "version": "1"}, "sampling": {}, "data": [],
             "compute": {"usd": None, "gpu_hours": None, "tokens": None}, "results": [],
             "conclusion": "c", "created_at": AT}  # fmt: skip
    path.write_bytes(_experiment.dump(_experiment.sign(draft, AUTHOR, at=AT)))
    return path


def test_seed_manifest_commits_the_seed_before_the_run(ws, capsys):
    store = ws / ".tine"
    store.mkdir()
    author = key_fingerprint(AUTHOR.public_key().public_bytes_raw())
    (store / "key-roles.toml").write_bytes(
        f'version = 1\n[roles]\nrunner = ["{author}"]\n'.encode()
    )
    pin_roles(store)
    chain_source(ws / "chain.tine", 6)
    code_path = chain_code(ws / "chain.py", 6)
    manifest = _manifest(ws / "exp.json", [11, 12])
    base = ("replay", "chain.tine", "--serve-recorded", "tool:lookup", "--live",
            f"code:{code_path}", "--inject", "timeout@tool:lookup~0.5")  # fmt: skip
    code, out = _json(capsys, *base, "--seed-manifest", str(manifest), "--save", "a.tine")
    assert code == 0, out
    inject = Run.load(ws / "a.tine").metadata["mixed_replay"]["inject"]
    assert inject["seed"] == 11 and inject["seed_source"]["kind"] == "manifest"
    assert inject["seed_source"]["digest"].startswith("sha256:")
    code, out = _tine(capsys, *base, "--seed-manifest", str(manifest), "--seed", "13")
    assert code == 1 and "not one the manifest commits" in out  # no re-roll past the manifest
    doc = json.loads(manifest.read_bytes())
    doc["seeds"] = [13]
    manifest.write_bytes(_experiment.dump(doc))
    code, out = _tine(capsys, *base, "--seed-manifest", str(manifest), "--seed", "13")
    assert code == 1 and "does not verify" in out
