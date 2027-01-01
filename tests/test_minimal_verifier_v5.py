"""The standalone verifier reads format v5 (SPEC Part 10) and agrees with ``tine verify``."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import zlib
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


def _unsigned_field(block: dict) -> None:
    block["junk"] = 1


def _null_header(block: dict) -> None:
    block.update(key_id=None, signer=None, signed_at=None)


def _upper_case(block: dict) -> None:
    block["value"] = block["value"].upper()


def _spaced(block: dict) -> None:
    block["value"] = " ".join(block["value"][i : i + 2] for i in range(0, 128, 2))


def _upper_case_key(block: dict) -> None:
    block["public_key"] = block["public_key"].upper()


def _unknown_algorithm(block: dict) -> None:
    block["alg"] = "none"


@pytest.mark.parametrize("name", ["signed.tine", "v2.tine"])
@pytest.mark.parametrize(
    "edit",
    (
        _unsigned_field,
        _null_header,
        _upper_case,
        _spaced,
        _upper_case_key,
        _unknown_algorithm,
    ),
    ids=lambda f: f.__name__.strip("_"),
)
def test_a_respelled_signature_block_fails_in_both(room, capsys, monkeypatch, edit, name):
    if name == "v2.tine":
        monkeypatch.setenv("OPENTINE_FORMAT", "2")
        seed, public = generate_ed25519()
        (room / "ed.pub").write_text(public + "\n", encoding="utf-8")
        Run.load("run.tine").save("v2.tine", sign_key=seed, sign_algorithm="ed25519")
    data = json.loads((room / name).read_text("utf-8"))
    assert (data["format_version"] == 2) is (name == "v2.tine")
    assert _agree(capsys, name, "--pubkey", "ed.pub")["ok"]
    edit(
        data["signatures"][0]
        if "signatures" in data
        else data["metadata"]["integrity"]["signature"]
    )
    (room / "bad.tine").write_text(json.dumps(data), encoding="utf-8")
    report = _agree(capsys, "bad.tine", "--pubkey", "ed.pub")
    assert report["reasons"]["signature"] == "signature.error" and not report["ok"]
    assert _agree(capsys, "bad.tine")["reasons"]["signature"] == "signature.no-key"


def test_half_a_character_in_a_signature_block_is_refused_by_both(room, capsys):
    data = json.loads((room / "signed.tine").read_text("utf-8"))
    data["signatures"][0]["key_id"] = "\ud800"
    (room / "bad.tine").write_text(json.dumps(data), encoding="utf-8")
    report = _agree(capsys, "bad.tine", "--pubkey", "ed.pub")
    assert report["reasons"]["digest"] == "artifact.malformed-json" and not report["ok"]


@pytest.mark.parametrize("value", [1, True, 1.5, {}, None, "x", "17 blocks"])
def test_signatures_must_be_a_short_list_in_both(room, capsys, value):
    data = json.loads((room / "signed.tine").read_text("utf-8"))
    data["signatures"] = data["signatures"] * 17 if value == "17 blocks" else value
    (room / "bad.tine").write_text(json.dumps(data), encoding="utf-8")
    for flags in ((), ("--pubkey", "ed.pub")):
        report = _agree(capsys, "bad.tine", *flags)
        assert report["reasons"]["digest"] == "digest.mismatch" and not report["ok"]


def _wrapped(body: bytes, length: bytes | None = None, tail: bytes = b"") -> bytes:
    size, declared = len(body), b""
    while size > 0x7F:
        declared, size = declared + bytes([size & 0x7F | 0x80]), size >> 7
    declared += bytes([size])
    return b"TINEZ1\0\x01" + (length or declared) + zlib.compress(body) + tail


def test_a_compressed_file_has_one_spelling_in_both(room, capsys):
    body = (room / "signed.tine").read_bytes()
    (room / "z.tine").write_bytes(_wrapped(body))
    assert _agree(capsys, "z.tine", "--pubkey", "ed.pub")["ok"]
    size = len(body)
    assert 1 << 7 < size < 1 << 14
    long = bytes([size & 0x7F | 0x80, size >> 7 | 0x80, 0])
    for bad in (_wrapped(body, tail=b"JUNK"), _wrapped(body, length=long),
                _wrapped(body, length=b"\xff" * 12 + b"\x01"), _wrapped(body)[:-3],
                _wrapped(_wrapped(body))):  # fmt: skip
        (room / "bad.tine").write_bytes(bad)
        assert not _agree(capsys, "bad.tine", "--pubkey", "ed.pub")["ok"]


@pytest.mark.parametrize(("spelled", "ok"), [("1.0", True), ("1e0", True), ("1.5", False),
                                             ("true", False), ('"1"', False)])  # fmt: skip
def test_schema_is_read_by_its_value_in_both(room, capsys, spelled, ok):
    """SPEC 9.3: the stored header is the canonical encoding of the number."""
    text = (room / "signed.tine").read_text("utf-8")
    (room / "s.tine").write_text(text.replace('"schema":1,', f'"schema":{spelled},'), "utf-8")
    assert spelled in (room / "s.tine").read_text("utf-8")
    assert _agree(capsys, "s.tine", "--pubkey", "ed.pub")["ok"] is ok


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
