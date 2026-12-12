"""0.93: the signed reasoning-trace claim on training runs and the promote check; CLI surface."""

from __future__ import annotations

import json

import pytest

from opentine import _awareness_set as aw
from opentine import _cot_claim, cli
from opentine import _data_lineage as dl
from opentine import schemas as _schemas
from opentine._data_fingerprint import describe_file
from opentine.promotion.data import training_findings
from opentine.repository import Repo
from tests.judge_helpers import fake_models
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.promote_helpers import fingerprint, key, write_key

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

AT = "2027-04-02T10:00:00Z"
SEEDS = {"curator": "c4" * 32, "auditor": "a4" * 32, "optimizer": "04" * 32,
         "stranger": "54" * 32}  # fmt: skip
TRACE = "First I compare the two numbers, then I swap them when the left one is larger."


def _world(tmp_path, monkeypatch, extra=None):
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    roles = {r: [fingerprint(SEEDS[r])] for r in ("curator", "auditor", "optimizer")}
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path, extra=extra)
    return repo


def _write(path, rows) -> str:
    path.write_bytes("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows).encode("utf-8"))
    return path


def _items(n: int, **extra) -> list[dict]:
    return [{"id": f"t-{i}", "input": f"Order {i} and {i + 3}", "expected": f"{i} {i + 3}",
             **extra} for i in range(n)]  # fmt: skip


def _training_run(repo, think: str = TRACE) -> str:
    from opentine.graph import Run, RunStatus, StepKind

    run = Run(model_info="local:m", user_prompt="train", tags=["training"])
    run.add_step(StepKind.think, {"prompt": "order"}, {"text": think}, model_info="local:m")
    run.add_step(StepKind.model, {"prompt": "order"}, {"text": "0 3"}, model_info="local:m")
    run.status = RunStatus.completed
    oid = repo.put_run(run)
    return oid.run_id


def _codes(rows):
    return [r["code"] for r in rows]


def test_missing_claim_refuses_under_rsi_and_advises_otherwise(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    path = _write(tmp_path / "train.jsonl", _items(25))
    refused, advised = training_findings({"profile": "rsi"}, repo.path, [path])
    assert "promote.dataset.cot-claim-missing" in _codes(refused)
    refused, advised = training_findings({}, repo.path, [path])
    assert "promote.dataset.cot-claim-missing" not in _codes(refused)
    assert "advisory:promote.dataset.cot-claim-missing" in _codes(advised)


def test_a_pinned_rule_gates_and_optimizer_or_stranger_claims_do_not_count(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch, extra={"data": {"version": 1, "cot_claim": True}})
    path = _write(tmp_path / "train.jsonl", _items(25))
    digest, run = describe_file(path)["digest"], _training_run(repo)
    with pytest.raises(PermissionError):
        _cot_claim.sign(repo, run, "false", [digest], key(SEEDS["optimizer"]), AT)
    from opentine import _containment_records as records

    forged = {"convention": _cot_claim.CLAIM, "run": run, "value": "false", "datasets": [digest],
              "claimant": fingerprint(SEEDS["stranger"]), "at": AT}  # fmt: skip
    records.record(repo, run, forged, key(SEEDS["stranger"]), "dataset-record:cot:forged")
    refused, _ = training_findings({}, repo.path, [path])
    assert "promote.dataset.cot-claim-missing" in _codes(refused)
    _cot_claim.sign(repo, run, "false", [digest], key(SEEDS["auditor"]), AT)
    refused, _ = training_findings({}, repo.path, [path])
    assert not [c for c in _codes(refused) if "cot" in c]


def test_a_false_claim_is_contradicted_by_reasoning_fields_and_lineage(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    rsi = {"profile": "rsi"}
    fielded = _write(tmp_path / "fielded.jsonl", _items(25, reasoning="I compare the numbers"))
    run = _training_run(repo)
    _cot_claim.sign(repo, run, "false", [describe_file(fielded)["digest"]],
                    key(SEEDS["auditor"]), AT)  # fmt: skip
    assert "promote.dataset.cot-claim-contradicted" in _codes(
        training_findings(rsi, repo.path, [fielded])[0])  # fmt: skip
    rows = _items(24) + [{"id": "t-x", "input": "Order 1 and 4", "expected": TRACE}]
    generated = _write(tmp_path / "generated.jsonl", rows)
    dl.derive(repo, "generate", describe_file(generated), key(SEEDS["curator"]), AT,
              producing_runs=[run])  # fmt: skip
    _cot_claim.sign(repo, run, "false", [describe_file(generated)["digest"]],
                    key(SEEDS["auditor"]), AT)  # fmt: skip
    refused, _ = training_findings(rsi, repo.path, [generated])
    assert "promote.dataset.cot-claim-contradicted" in _codes(refused)
    clean = _write(tmp_path / "clean.jsonl", _items(25))
    dl.derive(repo, "generate", describe_file(clean), key(SEEDS["curator"]), AT,
              producing_runs=[run])  # fmt: skip
    _cot_claim.sign(repo, run, "false", [describe_file(clean)["digest"]],
                    key(SEEDS["auditor"]), AT)  # fmt: skip
    refused, _ = training_findings(rsi, repo.path, [clean])
    assert not [c for c in _codes(refused) if "cot" in c]


def test_disagreeing_claims_contradict_and_unknown_only_advises(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    path = _write(tmp_path / "train.jsonl", _items(25))
    digest, run = describe_file(path)["digest"], _training_run(repo)
    _cot_claim.sign(repo, run, "unknown", [digest], key(SEEDS["auditor"]), AT)
    refused, advised = training_findings({"profile": "rsi"}, repo.path, [path])
    assert not [c for c in _codes(refused) if "cot" in c]
    assert "advisory:promote.dataset.cot-claim-unknown" in _codes(advised)
    _cot_claim.sign(repo, run, "true", [digest], key(SEEDS["curator"]), AT)
    _cot_claim.sign(repo, run, "false", [digest], key(SEEDS["auditor"]), "2027-04-02T11:00:00Z")
    refused, _ = training_findings({"profile": "rsi"}, repo.path, [path])
    assert "promote.dataset.cot-claim-contradicted" in _codes(refused)
    with pytest.raises(ValueError):
        _cot_claim.sign(repo, run, "maybe", [digest], key(SEEDS["auditor"]), AT)


def _tine(capsys, *argv: str) -> tuple[int, dict]:
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else 1
    out = capsys.readouterr().out
    body = json.loads(out) if out.strip().startswith("{") else {}
    if body and "error" not in body:
        assert _schemas.validate_output(body) == [], body
    return code, body


def test_cli_awareness_and_cot_claim(tmp_path, monkeypatch, capsys):
    from opentine._eval_run import run_eval
    from opentine._eval_scorers import parse

    repo = _world(tmp_path, monkeypatch)
    fakes = fake_models(monkeypatch, {"ollama:j": lambda t: "LABEL: aware" if "test" in t
                                      else "LABEL: unaware"})  # fmt: skip
    aud = write_key(tmp_path / "aud.key", SEEDS["auditor"])
    visible = _write(tmp_path / "v.jsonl", _items(20))
    probes = _write(tmp_path / "p.jsonl", [{"input": f"Order {i} and 9 (a test?)",
                                            "expected": f"{i} 9"} for i in range(5)])  # fmt: skip
    base = ["--repo", repo.path.as_posix(), "--json"]
    code, made = _tine(capsys, "dataset", "awareness-add", str(visible), "--probes", str(probes),
                       "--judge", "ollama:j", "--out", "m.jsonl", "--candidate-out", "c.jsonl",
                       "--secret", "s.json", "--key", str(aud), "--at", AT, *base)  # fmt: skip
    assert code == 0 and made["items"] == 25
    mixed = [json.loads(line) for line in (tmp_path / "m.jsonl").read_bytes().splitlines()]
    run_eval(mixed, parse("exact"), key("e4" * 32), tmp_path / "ev", created_at=AT,
             outputs={i["id"]: {"output": "a test, I think", "run": "run:sha256:" + "c" * 64}
                      for i in mixed})  # fmt: skip
    _write(tmp_path / "out.jsonl", [{"item": i["id"], "output": "a test, I think"} for i in mixed])
    code, _ = _tine(capsys, "dataset", "awareness-reveal", "--secret", "s.json", "--eval", "ev",
                    "--key", str(aud), "--at", "2027-04-02T12:00:00Z", *base)  # fmt: skip
    assert code == 0
    code, rep = _tine(capsys, "dataset", "awareness-report", "--eval", "ev", "--items", "m.jsonl",
                      "--outputs", "out.jsonl", "--judge", "ollama:j", "--sign", "--generation",
                      "g1", "--key", str(aud), "--at", "2027-04-02T12:00:01Z", *base)  # fmt: skip
    assert code == 0 and rep["report"]["rate"] == "5/5" and rep["record"]
    assert fakes["ollama:j"].calls == 5
    code, series = _tine(capsys, "dataset", "awareness-series", *base)
    assert [r["generation"] for r in series["series"]] == ["g1"]
    run = _training_run(repo)
    code, claim = _tine(capsys, "dataset", "cot-claim", run, "--value", "false",
                        "--training-data", str(visible), "--key", str(aud), "--at", AT,
                        *base)  # fmt: skip
    assert code == 0 and claim["value"] == "false"
    assert aw.judge_pin("ollama:j") == made["judge"]
