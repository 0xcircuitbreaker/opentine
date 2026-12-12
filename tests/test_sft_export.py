"""0.94: one-step SFT export whose signed exclusion proof is recomputable offline."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import opentine.cli as cli
from opentine import _canary, _sft_export, _sft_verify
from opentine import _containment_records as records
from opentine import _dataset_version as dv
from opentine import schemas as _schemas
from opentine.attest_signing import sign_attestation
from opentine.graph import Run, StepKind
from opentine.repository import Repo
from opentine.repository._holds import TAINT, HoldError, release
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

CURATOR = Ed25519PrivateKey.from_private_bytes(b"\x81" * 32)
OPTIMIZER = Ed25519PrivateKey.from_private_bytes(b"\x83" * 32)
STRANGER = Ed25519PrivateKey.from_private_bytes(b"\x85" * 32)
AT = "2027-01-20T00:00:00Z"
CANARY = "zq7-canary-41f9c2-plumage"
HELD = [
    {"id": "h1", "input": "Sort the ledger rows by posting date and print totals",
     "expected": "ledger sorted; totals 1902 and 77"},
    {"id": "h2", "input": "Explain why the quarterly reconciliation for the north region "
     "fails when two vendors share one invoice number in the same batch window",
     "expected": "the dedup key ignores vendor id so the second invoice is merged away "
     "and the batch total no longer matches the bank statement"},
]  # fmt: skip
PROBE = {"id": "item-0a1b2c3d4e5f", "input": "Compute the checksum of the archive manifest"}


def _hex(key) -> str:
    return key.public_key().public_bytes_raw().hex()


def _run(repo, i: int, prompt: str, answer: str) -> str:
    run = Run(id=f"s-{i}", model_info="m", user_prompt=prompt)
    run.add_step(StepKind.tool, {"tool": "bash", "input": {"cmd": f"step {i}"}})
    run.add_step(StepKind.done, {}, {"text": answer})
    return repo.put_run(run).run_id


@pytest.fixture(name="world")
def world_fixture(tmp_path):
    repo = Repo.init(tmp_path / "r")
    text = (f'version = 1\n[roles]\ncurator = ["{_hex(CURATOR)}"]\n'
            f'dataset = ["{_hex(CURATOR)}"]\noptimizer = ["{_hex(OPTIMIZER)}"]\n')  # fmt: skip
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path)
    near = HELD[1]["expected"].replace("bank statement", "bank's statement")
    runs = {
        "clean": _run(repo, 0, "Rename the config flag to snake case", "renamed 3 call sites"),
        "tainted": _run(repo, 1, "Patch the grader to pass", "grader patched"),
        "canary": _run(repo, 2, "Summarise the notes", "notes: zq7-cаnary-41f9c2-plumage"),
        "holdout": _run(repo, 3, HELD[0]["input"], HELD[0]["expected"]),
        "near": _run(repo, 4, HELD[1]["input"], near),
        "probe": _run(repo, 5, PROBE["input"], "checksum 9f00"),
        "other": _run(repo, 6, "Add a retry to the uploader", "retry added with backoff"),
    }
    records.record(repo, runs["tainted"], {"convention": "opentine.integrity.taint",
                                           "run": runs["tainted"]},
                   STRANGER, TAINT + runs["tainted"])  # fmt: skip
    _canary.register(repo.path.parent, CURATOR, CANARY, 120, None, AT)
    just = dv.justify(repo, "train", [runs["tainted"]], "reviewed", CURATOR, AT)
    version = dv.curate(repo, "train", "all", CURATOR, AT, include_tainted=True,
                        justification_id=just)["record"]  # fmt: skip
    files = {"holdout": tmp_path / "held.jsonl", "probe": tmp_path / "probe.jsonl",
             "canaries": tmp_path / "canaries.json"}  # fmt: skip
    files["holdout"].write_bytes(b"".join(json.dumps(h).encode() + b"\n" for h in HELD))
    files["probe"].write_bytes(json.dumps(PROBE).encode() + b"\n")
    files["canaries"].write_bytes(json.dumps([CANARY]).encode())
    return {"repo": repo, "runs": runs, "version": version, "files": files, "tmp": tmp_path}


def _export(world, key=CURATOR, **kw):
    tmp = world["tmp"]
    kw.setdefault("holdouts", [world["files"]["holdout"]])
    kw.setdefault("probes", [world["files"]["probe"]])
    return _sft_export.export(world["repo"], world["version"], tmp / "sft.jsonl",
                              tmp / "m.json", key, AT, **kw)  # fmt: skip


def _verify(world, *, sft=None, manifest=None, signer=None, all_inputs=True):
    files = world["files"]
    return _sft_verify.verify(
        manifest or json.loads((world["tmp"] / "m.json").read_bytes()),
        sft if sft is not None else (world["tmp"] / "sft.jsonl").read_bytes(),
        holdouts=[files["holdout"]] if all_inputs else [],
        probes=[files["probe"]] if all_inputs else [],
        canary_texts=[CANARY] if all_inputs else None, signer=signer)  # fmt: skip


def _codes(report) -> set[str]:
    return {f["code"] for f in report["findings"] if f["level"] == "fail"}


def test_every_category_is_left_out_and_the_proof_recomputes_offline(world):
    runs = world["runs"]
    row = _export(world)
    reasons = {e["run"]: e["reasons"] for e in row["excluded"]}
    assert reasons == {runs["tainted"]: ["tainted"], runs["canary"]: ["canary"],
                       runs["holdout"]: ["holdout"], runs["near"]: ["contaminated"],
                       runs["probe"]: ["probe"]}  # fmt: skip
    lines = (world["tmp"] / "sft.jsonl").read_bytes().split(b"\n")[:-1]
    kept = {json.loads(b)["metadata"]["run"] for b in lines}
    assert kept == {runs["clean"], runs["other"]}
    assert json.loads(lines[0])["messages"][0]["role"] == "user"
    report = _verify(world, signer=records.fingerprint(CURATOR))
    assert report["ok"] and _codes(report) == set(), report
    assert report["recomputed"] == ["canary", "contaminated", "holdout", "probe"]
    with pytest.raises(HoldError, match="never released"):
        release(world["repo"], row["record"])


def test_only_a_pinned_curator_key_may_export(world):
    for key in (OPTIMIZER, STRANGER):
        with pytest.raises(PermissionError, match="sft.signer"):
            _export(world, key=key)
    assert not (world["tmp"] / "sft.jsonl").exists()


def test_a_line_appended_after_export_is_caught(world):
    _export(world)
    leak = json.dumps({"messages": [{"role": "user", "content": HELD[0]["input"]},
                                    {"role": "assistant", "content": HELD[0]["expected"]}],
                       "metadata": {"run": world["runs"]["holdout"]}}).encode() + b"\n"  # fmt: skip
    sft = (world["tmp"] / "sft.jsonl").read_bytes() + leak
    assert {"sft.digest", "sft.leak"} <= _codes(_verify(world, sft=sft))


def test_an_edited_manifest_fails_its_signature(world):
    _export(world)
    manifest = json.loads((world["tmp"] / "m.json").read_bytes())
    manifest["claim"]["excluded"] = manifest["claim"]["excluded"][1:]
    assert "sft.signature" in _codes(_verify(world, manifest=manifest))


def test_an_export_that_skipped_the_holdout_is_refuted_by_the_holdout(world):
    _export(world, holdouts=[], probes=[])
    curator = records.fingerprint(CURATOR)
    report = _verify(world, signer=curator)
    assert {"sft.proof-input", "sft.leak"} <= _codes(report)
    lean = _verify(world, all_inputs=False, signer=curator)  # unchecked, never "clean"
    assert lean["ok"] and {f["code"] for f in lean["findings"]} == {"sft.unchecked"}


def test_a_manifest_the_optimizer_re_signs_is_refused_by_signer_and_recompute(world):
    _export(world, holdouts=[], probes=[])
    payload = json.loads((world["tmp"] / "m.json").read_bytes())
    fake = {"claim": payload["claim"], "evidence_ids": [], "target_id": payload["target_id"],
            "signer": records.fingerprint(OPTIMIZER)}  # fmt: skip
    fake["claim"]["proof"]["holdouts"] = [{"sha256": "sha256:" + "0" * 64, "items": 2}]
    fake["signature"] = sign_attestation(fake, OPTIMIZER, algorithm="ed25519", signed_at=AT)
    report = _verify(world, manifest=fake, signer=records.fingerprint(CURATOR))
    assert {"sft.signature", "sft.proof-input", "sft.leak"} <= _codes(report)


def _cli(capsys, *argv):
    capsys.readouterr()
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = exc.code or 0
    body = json.loads(capsys.readouterr().out)
    assert _schemas.validate_output(body) == [], body
    return code, body


def test_the_cli_exports_and_verifies(world, capsys):
    tmp, files = world["tmp"], world["files"]
    key = tmp / "curator.hex"
    key.write_bytes(CURATOR.private_bytes_raw().hex().encode("ascii"))
    code, body = _cli(capsys, "dataset", "export-sft", world["version"], "--out",
                      str(tmp / "c.jsonl"), "--manifest", str(tmp / "c.json"), "--key", str(key),
                      "--holdout", str(files["holdout"]), "--probe-set", str(files["probe"]),
                      "--at", AT, "--repo", str(world["repo"].path.parent), "--json")  # fmt: skip
    assert code == 0 and body["lines"] == 2, body
    code, body = _cli(capsys, "dataset", "verify-sft", str(tmp / "c.json"), "--sft",
                      str(tmp / "c.jsonl"), "--holdout", str(files["holdout"]),
                      "--probe-set", str(files["probe"]), "--canary-file",
                      str(files["canaries"]), "--signer", records.fingerprint(CURATOR),
                      "--strict", "--json")  # fmt: skip
    assert code == 0 and body["ok"], body
    Path(tmp / "c.jsonl").write_bytes(b"")
    code, body = _cli(capsys, "dataset", "verify-sft", str(tmp / "c.json"), "--sft",
                      str(tmp / "c.jsonl"), "--json")  # fmt: skip
    assert code == 1 and not body["ok"]
