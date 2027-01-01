"""The standalone verifier reads format v5 (SPEC Part 10) and agrees with ``tine verify``."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from opentine import Run, RunStatus, StepKind, cli
from opentine.kernel import canonical_json
from opentine.signing import generate_ed25519

VERIFIER = Path(__file__).resolve().parent.parent / "docs/conformance/minimal_verifier.py"


@pytest.fixture
def room(monkeypatch, tmp_path: Path) -> Path:
    for name in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    for name in ("OPENTINE_OUTPUT", "OPENTINE_FORMAT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("OPENTINE_COMPRESS", "0")
    monkeypatch.chdir(tmp_path)
    run = Run(id="five", model_info="mock-model", user_prompt="p")
    run.add_step(StepKind.think, {"text": "caf\u00e9 \U0001f600\r\n\x00 end"})
    run.add_step(StepKind.done, {"text": "done"})
    run.status = RunStatus.completed
    run.save(tmp_path / "run.tine")
    seed, public = generate_ed25519()
    (tmp_path / "ed.pub").write_text(public + "\n", encoding="utf-8")
    run.save(tmp_path / "signed.tine", sign_key=seed, sign_algorithm="ed25519")
    return tmp_path


def _minimal(*argv: str) -> tuple[int, dict]:
    command = [sys.executable, "-I", str(VERIFIER), *argv]
    done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.stdout, done.stderr
    return done.returncode, json.loads(done.stdout)


def _agree(capsys, *argv: str) -> dict:
    """Both verifiers' exit code, verdict, and digest and signature outcomes."""
    code, mine = _minimal("artifact", *argv)
    ref_code = 0
    try:
        cli.main(["verify", *argv, "--offline", "--json"])
    except SystemExit as exc:
        ref_code = int(exc.code or 0)
    ref = json.loads(capsys.readouterr().out)
    assert (code, mine["verdict"]) == (ref_code, ref["verdict"])
    ours, theirs = ({c["name"]: c for c in r["checks"]} for r in (mine, ref))
    for name in ("digest", "signature"):
        assert ours[name]["outcome"] == theirs[name]["outcome"], name
    return {**mine, "reasons": {n: c["reason"] for n, c in ours.items()}}


def _blob(data: dict) -> str:
    return next(o for o, e in data["objects"].items() if e["encoding"] == "text" and e["text"])


def test_a_v5_run_passes_and_names_the_same_root(room, capsys):
    data = json.loads((room / "run.tine").read_text("utf-8"))
    assert (data["format_version"], data["kind"]) == (5, "tine-artifact/5")
    report = _agree(capsys, "run.tine")
    assert report["ok"] and report["digest"] == data["root"] and report["run_id"] == "five"
    assert report["reasons"]["digest"] == "digest.match"


def test_a_v5_signature_is_checked(room, capsys):
    assert _agree(capsys, "signed.tine", "--pubkey", "ed.pub")["reasons"]["signature"] == (
        "signature.verified"
    )
    (room / "other.pub").write_text(generate_ed25519()[1] + "\n", encoding="utf-8")
    report = _agree(capsys, "signed.tine", "--pubkey", "other.pub")
    assert report["reasons"]["signature"] == "signature.mismatch" and not report["ok"]


def test_a_dataset_of_v5_runs_passes(room):
    code, report = _minimal("dataset", ".")
    assert code == 0 and len(report["runs"]) == 2 and all(r["ok"] for r in report["runs"])


def _change_text(data: dict) -> None:
    data["objects"][_blob(data)]["text"] += "!"


def _not_a_string(data: dict) -> None:
    data["objects"][_blob(data)]["text"] = 7


def _lone_surrogate(data: dict) -> None:
    data["objects"][_blob(data)]["text"] = "\ud800"


def _extra_key(data: dict) -> None:
    data["objects"][_blob(data)]["data"] = ""


def _text_as_base64(data: dict) -> None:
    entry = data["objects"][_blob(data)]
    entry["data"] = base64.b64encode(entry.pop("text").encode("utf-8")).decode("ascii")
    entry["encoding"] = "raw"


def _wrong_oid(data: dict) -> None:
    data["objects"]["blob:sha256:" + "0" * 64] = data["objects"].pop(_blob(data))


def _text_on_a_json_object(data: dict) -> None:
    oid = next(o for o in data["objects"] if o.startswith("event:"))
    data["objects"][oid] = {"encoding": "text", "schema": 1, "text": "x", "type": "event"}


def _absent_root(data: dict) -> None:
    data["root"] = "run:sha256:" + "0" * 64


def _root_is_not_a_run(data: dict) -> None:
    data["root"] = _blob(data)


def _changed_root_body(data: dict) -> None:
    data["objects"][data["root"]]["body"]["source_run_id"] = "someone-else"


def _v4_kind(data: dict) -> None:
    data["kind"] = "tine-artifact/4"


TAMPERS = (_change_text, _not_a_string, _lone_surrogate, _extra_key, _text_as_base64, _wrong_oid,
           _text_on_a_json_object, _absent_root, _root_is_not_a_run, _changed_root_body,
           _v4_kind)  # fmt: skip


@pytest.mark.parametrize("edit", TAMPERS, ids=lambda f: f.__name__.strip("_"))
def test_a_changed_v5_file_fails_in_both(room, capsys, edit):
    data = json.loads((room / "signed.tine").read_text("utf-8"))
    edit(data)
    (room / "bad.tine").write_text(json.dumps(data), encoding="utf-8")
    assert not _agree(capsys, "bad.tine", "--pubkey", "ed.pub")["ok"]


def test_duplicate_keys_fail_in_both(room, capsys):
    text = (room / "run.tine").read_text("utf-8")
    forged = text.replace('"encoding":"text"', '"encoding":"text","encoding":"text"', 1)
    assert forged != text
    (room / "bad.tine").write_bytes(forged.encode("utf-8"))
    report = _agree(capsys, "bad.tine")
    assert report["reasons"]["digest"] == "artifact.malformed-json"


def test_bytes_that_are_not_utf8_stay_base64(room):
    """A blob that is not text keeps the v4 spelling (SPEC 10.2)."""
    data = json.loads((room / "run.tine").read_text("utf-8"))
    body = b"\xed\xa0\x80\xff"
    oid = "blob:sha256:" + hashlib.sha256(b"blob\x001\x00" + body).hexdigest()
    entry = {"data": base64.b64encode(body).decode(), "encoding": "raw", "schema": 1}
    data["objects"][oid] = {**entry, "type": "blob"}
    (room / "binary.tine").write_bytes(canonical_json(data))
    assert _minimal("artifact", "binary.tine")[0] == 0


@pytest.mark.skipif(sys.version_info < (3, 14), reason="needs compression.zstd")
def test_damaged_zstd_data_is_a_failed_check_not_a_traceback(room):
    (room / "bad.tine").write_bytes(b"TINEZ1\0\x02\x05not zstd")
    code, report = _minimal("artifact", "bad.tine")
    assert code == 1 and report["checks"][0]["reason"] == "artifact.malformed-json"
