"""0.97 review: holes found red-teaming mixed replay, each with its adversary."""

from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _experiment, cli
from opentine import _mixed_faults as faults
from opentine._mixed_check import check
from opentine._mixed_match import request_key
from opentine._mixed_replay import SERVED, run_mixed
from opentine._signing_pins import key_fingerprint
from opentine.core import Run, StepKind
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.mixed_replay_helpers import FIXED, chain_code, chain_source, incident, rebuild

AT = "2026-11-20T10:00:00Z"
RUNNER = Ed25519PrivateKey.from_private_bytes(b"\x51" * 32)
OPTIMIZER = Ed25519PrivateKey.from_private_bytes(b"\x52" * 32)


def _fp(key) -> str:
    return key_fingerprint(key.public_key().public_bytes_raw())


# ---- request collision adversary ------------------------------------------- #


def test_a_data_id_in_tool_arguments_is_not_a_tool_call_id():
    a = {"name": "fetch", "arguments": {"id": "user-1"}}
    b = {"name": "fetch", "arguments": {"id": "user-2"}}
    assert request_key("tool:fetch", a) != request_key("tool:fetch", b)


def test_a_data_id_in_a_model_request_is_not_renumbered():
    a = {"messages": [{"role": "user", "content": "x", "id": "order-1"}]}
    b = {"messages": [{"role": "user", "content": "x", "id": "order-2"}]}
    assert request_key("model", a) != request_key("model", b)


def test_tool_call_ids_are_still_renumbered():
    def req(cid):
        call = {"id": cid, "type": "tool_use", "name": "p", "input": {}}
        turn = {"role": "tool", "tool_use_id": cid, "content": "1"}
        return {"messages": [{"role": "assistant", "content": [call]}, turn]}

    assert request_key("model", req("toolu_a")) == request_key("model", req("toolu_b"))
    fn = {"id": "call_a", "type": "function", "function": {"name": "p", "arguments": "{}"}}
    other = {**fn, "id": "call_b"}
    assert request_key("model", {"calls": [fn]}) == request_key("model", {"calls": [other]})


# ---- hidden served step adversary ------------------------------------------- #


def test_a_model_step_with_its_served_claim_and_cut_stripped_is_a_finding(tmp_path):
    source = incident(tmp_path / "s.tine")
    mixed = run_mixed(source, FIXED, ["model", "tool:prices"])
    assert check(mixed, source) == []
    record = dict(mixed.metadata["mixed_replay"])
    record["cut"] = {"serve": ["tool:prices"], "live": ["code"]}
    record["served"] = 1

    def strip(_i, f):
        if f["kind"] == StepKind.model:
            f["tool_info"] = {k: v for k, v in f["tool_info"].items() if k != SERVED}
            f["outputs"] = {"text": "forged"}
        return f

    forged = rebuild(mixed, strip)
    forged.metadata["mixed_replay"] = record
    assert any("model step" in p for p in check(forged, source))


# ---- seed commitment adversary ---------------------------------------------- #


def _manifest(seeds, key):
    sha = "sha256:" + "a" * 64
    draft = {"convention": _experiment.CONVENTION, "experiment": "faults", "seeds": seeds,
             "hypothesis": "h", "code_digest": sha, "container_digest": None,
             "model": {"id": "m", "version": "1"}, "sampling": {}, "data": [],
             "compute": {"usd": None, "gpu_hours": None, "tokens": None}, "results": [],
             "conclusion": "c", "created_at": AT}  # fmt: skip
    return _experiment.sign(draft, key, at=AT)


@pytest.fixture
def ws(tmp_path, monkeypatch):
    for name in ("OPENTINE_OUTPUT", "OPENTINE_FORMAT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(cli, "RUNS_DIR", tmp_path / ".tine_runs")
    monkeypatch.chdir(tmp_path)
    store = tmp_path / ".tine"
    store.mkdir()
    (store / "key-roles.toml").write_bytes(
        f'version = 1\n[roles]\nrunner = ["{_fp(RUNNER)}", "{_fp(OPTIMIZER)}"]\n'
        f'optimizer = ["{_fp(OPTIMIZER)}"]\n'.encode("ascii")
    )
    pin_roles(store)
    chain_source(tmp_path / "chain.tine", 6)
    chain_code(tmp_path / "chain.py", 6)
    return tmp_path


def _tine(capsys, *argv):
    capsys.readouterr()
    try:
        cli.main(list(argv))
        code = 0
    except SystemExit as exc:
        code = int(exc.code or 0)
    out = capsys.readouterr()
    return code, out.out + out.err


BASE = ("replay", "chain.tine", "--serve-recorded", "tool:lookup", "--live", "code:chain.py",
        "--inject", "timeout@tool:lookup~0.5")  # fmt: skip


def _write(ws, name, doc):
    (ws / name).write_bytes(_experiment.dump(doc))
    return name


def test_a_seed_manifest_signed_by_an_optimizer_or_unpinned_key_is_refused(ws, capsys):
    name = _write(ws, "opt.json", _manifest([11], OPTIMIZER))
    code, out = _tine(capsys, *BASE, "--seed-manifest", name, "--save", "a.tine")
    assert code == 1 and "pinned" in out, out
    stranger = Ed25519PrivateKey.from_private_bytes(b"\x53" * 32)
    name = _write(ws, "str.json", _manifest([11], stranger))
    code, out = _tine(capsys, *BASE, "--seed-manifest", name, "--save", "a.tine")
    assert code == 1 and "pinned" in out, out
    name = _write(ws, "ok.json", _manifest([11], RUNNER))
    code, out = _tine(capsys, *BASE, "--seed-manifest", name, "--save", "a.tine")
    assert code == 0, out


def test_a_seed_cannot_be_picked_from_the_manifest_list(ws, capsys):
    name = _write(ws, "ok.json", _manifest([11, 12, 13], RUNNER))
    code, out = _tine(capsys, *BASE, "--seed-manifest", name, "--seed", "12")
    assert code == 1 and "first" in out, out


def test_an_uncommitted_or_edited_seed_source_is_a_check_finding(ws, capsys):
    code, out = _tine(capsys, *BASE, "--seed", "3", "--save", "flag.tine")
    assert code in (0, 1), out
    code, out = _tine(capsys, "replay", "flag.tine", "--check-mixed", "chain.tine")
    assert code == 1 and "signed manifest" in out, out
    name = _write(ws, "ok.json", _manifest([11], RUNNER))
    _tine(capsys, *BASE, "--seed-manifest", name, "--save", "m.tine")
    code, out = _tine(capsys, "replay", "m.tine", "--check-mixed", "chain.tine")
    assert code == 0, out
    run = Run.load(ws / "m.tine")
    inject = run.metadata["mixed_replay"]["inject"]
    manifest = json.loads(base64.b64decode(inject["seed_source"]["manifest_b64"]))
    manifest["seeds"] = [12]  # re-rolled after the fact: the signature no longer holds
    blob = base64.b64encode(_experiment.dump(manifest)).decode("ascii")
    seed = 12
    inject = {**inject, "seed": seed, "commitment": faults.commitment(seed, inject["specs"]),
              "seed_source": {**inject["seed_source"], "manifest_b64": blob}}  # fmt: skip
    run.metadata["mixed_replay"] = {**run.metadata["mixed_replay"], "inject": inject}
    problems = check(run, Run.load(ws / "chain.tine"))
    assert any("manifest" in p for p in problems), problems
