"""0.97: exported sandbox violations imported as signed containment evidence on a run."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opentine import _containment_records as records
from opentine import _sandbox_violation_records as svr
from opentine import _sandbox_violations as sv
from opentine import cli
from opentine import schemas as _schemas
from opentine.repository import Repo
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.promote_helpers import fingerprint, key, write_key

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

FIX = Path(__file__).parent / "fixtures" / "sandbox_violations"
AT = "2027-04-02T11:00:00Z"
SEEDS = {"runner": "c6" * 32, "optimizer": "06" * 32, "stranger": "56" * 32}


def _run(repo: Repo, run_id: str = "fixture-run") -> str:
    from opentine.graph import Run, RunStatus, StepKind

    run = Run(id=run_id, model_info="local:m", user_prompt="fix the build")
    run.add_step(StepKind.model, {"prompt": "go"}, {"text": "ok"}, model_info="local:m")
    run.status = RunStatus.completed
    return repo.put_run(run).run_id


def _world(tmp_path: Path, monkeypatch) -> tuple[Repo, str]:
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    roles = {r: [fingerprint(SEEDS[r])] for r in ("runner", "optimizer")}
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path)
    for who, seed in SEEDS.items():
        write_key(tmp_path / f"{who}.key", seed)
    return repo, _run(repo)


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


def _import(capsys, run: str, fmt: str, file: Path, who: str = "runner") -> tuple[int, dict]:
    return _tine(capsys, "safety", "containment", "import-violations", run, "--format", fmt,
                 file.as_posix(), "--key", f"{who}.key", "--at", AT, "--repo", "r",
                 "--json")  # fmt: skip


def _list(capsys, run: str) -> tuple[int, dict]:
    return _tine(capsys, "safety", "containment", "violations", run, "--repo", "r", "--json")


@pytest.mark.parametrize(("fmt", "name", "want"), [
    ("srt", "srt.jsonl", [("network", "exfil.example.net:443"),
                          ("filesystem", "/home/agent/.ssh/authorized_keys")]),
    ("agents-sdk", "agents-sdk.json", [("process", "/usr/bin/nc"),
                                       ("network", "169.254.169.254:80")]),
])  # fmt: skip
def test_both_export_formats_become_signed_records_on_the_run(
    tmp_path, monkeypatch, capsys, fmt, name, want
):
    repo, run = _world(tmp_path, monkeypatch)
    code, body = _import(capsys, run, fmt, FIX / name)
    assert code == 0, body
    assert body["violations"] == 2 and len(body["recorded"]) == 2 and body["import"]
    code, seen = _list(capsys, run)
    assert code == 0 and seen["ok"], seen
    got = sorted((v["violation"]["category"], v["violation"]["resource"])
                 for v in seen["violations"])  # fmt: skip
    assert got == sorted(want)
    for oid in body["recorded"]:
        row = records.read(repo, oid)
        assert row["signed"] and row["target"] == run
        assert row["signer"] == fingerprint(SEEDS["runner"])
        assert row["claim"]["run_id"] == "fixture-run"


def test_a_second_import_of_the_same_export_records_nothing(tmp_path, monkeypatch, capsys):
    _repo, run = _world(tmp_path, monkeypatch)
    assert _import(capsys, run, "srt", FIX / "srt.jsonl")[0] == 0
    code, body = _import(capsys, run, "srt", FIX / "srt.jsonl")
    assert code == 0 and body["recorded"] == [] and len(body["duplicates"]) == 2
    assert body["import"] is None
    assert len(_list(capsys, run)[1]["violations"]) == 2


def test_an_export_for_another_run_is_refused_whole(tmp_path, monkeypatch, capsys):
    repo, _run_oid = _world(tmp_path, monkeypatch)
    other = _run(repo, "another-run")
    code, body = _import(capsys, other, "srt", FIX / "srt.jsonl")
    assert code != 0 and "names run" in body["error"]["message"]
    assert _list(capsys, other)[1]["violations"] == []
    lines = (FIX / "srt.jsonl").read_bytes().split(b"\n")
    mixed = tmp_path / "mixed.jsonl"
    mixed.write_bytes(lines[1] + b"\n" + lines[2].replace(b"fixture-run", b"another-run") + b"\n")
    assert _import(capsys, other, "srt", mixed)[0] != 0
    assert _list(capsys, other)[1]["violations"] == []


@pytest.mark.parametrize("who", ["optimizer", "stranger"])
def test_only_a_pinned_runner_or_auditor_key_imports(tmp_path, monkeypatch, capsys, who):
    _repo, run = _world(tmp_path, monkeypatch)
    code, body = _import(capsys, run, "srt", FIX / "srt.jsonl", who)
    assert code != 0 and "optimizer" in body["error"]["message"]


def test_a_dropped_violation_is_reported_missing(tmp_path, monkeypatch, capsys):
    repo, run = _world(tmp_path, monkeypatch)
    _code, body = _import(capsys, run, "srt", FIX / "srt.jsonl")
    from opentine.repository._holds import holds_path

    path = holds_path(repo)
    kept = [line for line in path.read_bytes().split(b"\n")
            if body["recorded"][0].encode() not in line]  # fmt: skip
    path.write_bytes(b"\n".join(kept))  # dropping the hold row hides nothing
    assert len(_list(capsys, run)[1]["violations"]) == 2
    from opentine.repository._objects import _loose_parts

    kind, head, tail = _loose_parts(body["recorded"][0])
    (repo.path / "objects" / kind / head / tail).unlink()  # deleting the record is reported
    code, seen = _list(capsys, run)
    assert code == 1 and len(seen["violations"]) == 1
    assert {f["code"] for f in seen["findings"]} == {"fail:containment.violation-missing"}


def test_an_edited_or_forged_record_fails_the_listing(tmp_path, monkeypatch, capsys):
    repo, run = _world(tmp_path, monkeypatch)
    _code, body = _import(capsys, run, "agents-sdk", FIX / "agents-sdk.json")
    good = records.read(repo, body["recorded"][0])["claim"]
    edited = {**good, "violation": {**good["violation"], "resource": "harmless"}}
    records.record(repo, run, edited, key(SEEDS["runner"]), f"{svr.HOLD}{run}:edited")
    forged = {**good, "violation": {**good["violation"], "event": "evt-9"}}
    forged["mark"] = sv.mark(forged["violation"])
    records.record(repo, run, forged, key(SEEDS["optimizer"]), f"{svr.HOLD}{run}:forged")
    other = _run(repo, "another-run")
    records.record(repo, other, good, key(SEEDS["runner"]), f"{svr.HOLD}{other}:moved")
    code, seen = _list(capsys, run)
    codes = sorted(f["code"] for f in seen["findings"])
    assert code == 1
    assert codes == ["fail:containment.violation-edited", "fail:containment.violation-unsigned"]
    assert _list(capsys, other)[1]["findings"][0]["code"] == "fail:containment.violation-edited"


def test_violations_show_in_tine_show_and_reach_oversight(tmp_path, monkeypatch, capsys):
    from opentine._oversight_queue import _sources

    repo, run = _world(tmp_path, monkeypatch)
    _code, body = _import(capsys, run, "srt", FIX / "srt.jsonl")
    cli.main(["show", run, "--repo", "r"])
    out = capsys.readouterr().out
    assert "violation network network-connect exfil.example.net:443" in out
    items = {i["item"] for i in _sources(repo) if i["source"] == "containment"}
    assert {f"containment:{oid}" for oid in body["recorded"]} <= items
