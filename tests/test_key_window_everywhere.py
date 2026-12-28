"""Every verdict asks whether the key was good when it signed.

``tine key revoke`` records that a key's later signatures count for nothing. The
answer must not depend on which command, which output format or which kind of
signed object asked.
"""

from __future__ import annotations

import ast
import json
from datetime import timedelta
from pathlib import Path

import pytest

from opentine import Run, RunStatus, cli
from opentine import _actions_manifest as manifest
from opentine import _actions_verdict as actions
from opentine._agent_keys import key_dir, trusted_fingerprints
from opentine._assurance import assess, proxy_marker
from opentine._key_lifecycle import save_registry, stamp
from opentine._key_lifecycle_verify import envelope, windows
from opentine._proxy_key import key_paths
from opentine._signing_keys import load_ed25519_private
from opentine.intoto import EnvelopeResult, sign_statement, verify_envelope
from opentine.repo import Repo
from opentine.sigstore_bundle import ReceiptResult
from tests.test_timestamp_offline import NOW, _tine
from tests.test_verified_block import Key

ROOT = Path(__file__).resolve().parents[1]
HOUR = timedelta(hours=1)
CODE = "lifecycle.revoked-unverified-time"


@pytest.fixture
def room(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(cli, "RUNS_DIR", tmp_path / ".tine_runs")
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture
def signed(room, monkeypatch):
    """A signed run, an attestation of it, and a signed tag and attestation in a repository."""
    key = Key(room, "k")
    raw = load_ed25519_private(key.private)
    run = Run(id="r1", model_info="mock", status=RunStatus.completed)
    run.save(room / "run.tine", sign_key=raw, sign_algorithm="ed25519")
    argv = ("export", "run.tine", "--format", "intoto", "--key-file", str(key.path))
    assert _tine(monkeypatch, *argv, "--output", "a.jsonl") == 0
    repo = Repo.init(room / "repo")
    oid = repo.put_run(run, ref="heads/main").run_id
    repo.attest(oid, {"verdict": "approved"}, signer="a", key=raw, algorithm="ed25519")
    argv = ("tag", "v1", oid, "-s", "--ed25519-key-file", str(key.path), "--repo", "repo")
    assert _tine(monkeypatch, *argv) == 0
    return key


def _paths(key: Key) -> dict[str, tuple[str, ...]]:
    pub = ("--pubkey", str(key.pub))
    attested = ("verify", "run.tine", "--attestation", "a.jsonl", *pub)
    tag = ("trust", "verify-tag", "v1", "--repo", "repo", *pub)
    return {
        "verify": ("verify", "run.tine", *pub),
        "verify --json": ("verify", "run.tine", *pub, "--json"),
        "verify --pin --json": ("verify", "run.tine", "--pin", key.fpr, "--json"),
        "verify --offline": ("verify", "run.tine", *pub, "--offline"),
        "attestation": attested,
        "attestation --json": (*attested, "--json"),
        "attestation --offline": (*attested, "--offline"),
        "repo verify": ("repo", "verify", "heads/main", "--repo", "repo", *pub),
        "repo verify --json": ("repo", "verify", "heads/main", "--repo", "repo", *pub, "--json"),
        "verify-tag": tag,
        "verify-tag --json": (*tag, "--json"),
        "migrate": ("repo", "migrate", "--to-v3", "run.tine", "--repo", "repo", *pub),
    }


PATHS = tuple(_paths(type("K", (), {"pub": "", "fpr": ""})()))


@pytest.mark.parametrize("name", PATHS)
def test_a_revoked_key_is_refused_wherever_it_is_checked(signed, monkeypatch, capsys, name):
    argv = _paths(signed)[name]
    assert _tine(monkeypatch, *argv) == 0
    save_registry({signed.fpr: {"revoked_at": stamp(NOW)}})
    capsys.readouterr()
    assert _tine(monkeypatch, *argv) != 0
    said = capsys.readouterr()
    if name != "verify-tag":  # its text form prints states only
        assert CODE in "".join((said.out + said.err).split())


@pytest.mark.parametrize("name", PATHS)
def test_an_unreadable_registry_lets_no_key_pass(signed, monkeypatch, name):
    from opentine._key_lifecycle import registry_path

    save_registry({})
    registry_path().write_text("{", encoding="utf-8")
    assert _tine(monkeypatch, *_paths(signed)[name]) != 0


def test_json_says_which_window_applied_and_exits_as_the_text_form_does(
    signed, monkeypatch, capsys
):
    argv = ("verify", "run.tine", "--pubkey", str(signed.pub), "--json")
    save_registry({signed.fpr: {"not_after": stamp(NOW + 10_000 * HOUR)}})
    capsys.readouterr()
    assert _tine(monkeypatch, *argv) == 0
    window = json.loads(capsys.readouterr().out)["signature"]["lifecycle"]
    assert (window["outcome"], window["reason"]) == (
        "unavailable-offline",
        "lifecycle.unverified-time",
    )
    save_registry({signed.fpr: {"revoked_at": stamp(NOW)}})
    assert _tine(monkeypatch, *argv) == 4
    body = json.loads(capsys.readouterr().out)
    assert _tine(monkeypatch, *argv[:-1]) == 4
    assert body["ok"] is False and body["signature"]["ok"] is False
    assert body["signature"]["state"] == "mismatch"
    assert body["signature"]["lifecycle"]["reason"] == CODE


def test_a_receipt_time_dates_an_attestation(room):
    key = Key(room, "k")
    save_registry({key.fpr: {"revoked_at": stamp(NOW)}})
    passed = EnvelopeResult(True, "verified", "ok", None, key.fpr)
    for hours, ok in ((-1, True), (1, False)):
        at = int((NOW + hours * HOUR).timestamp())
        found = envelope(passed, ReceiptResult(True, "verified", "ok", 1, at), None)
        assert found.ok is ok
    at = int((NOW - HOUR).timestamp())  # a receipt nobody checked dates nothing
    assert not envelope(passed, ReceiptResult(True, "unchecked", "", 1, at), None).ok


def test_a_revoked_proxy_key_witnesses_nothing(room):
    key = Key(room, "k")
    public = key_paths()[1]
    public.parent.mkdir(parents=True, exist_ok=True)
    public.write_text(key.public, encoding="ascii")
    run = Run(id="r", status=RunStatus.completed)
    run.metadata["capture"] = proxy_marker("record-proxy")
    raw = load_ed25519_private(key.private)
    run.save(room / "run.tine", sign_key=raw, sign_algorithm="ed25519")
    assert assess(room / "run.tine")["verified"] == "T2"
    save_registry({key.fpr: {"revoked_at": stamp(NOW)}})
    found = assess(room / "run.tine")
    assert (found["verified"], found["witness"]) == ("T0", None)
    assert CODE in found["reasons"][0]


def test_a_revoked_agent_key_does_not_verify_actions(room):
    key = Key(room, "k")
    key_dir().mkdir(parents=True)
    (key_dir() / "claude.pub").write_text(key.public, encoding="ascii")
    run = Run(id="r", status=RunStatus.completed)
    stored = manifest.sign(run, load_ed25519_private(key.private), algorithm="ed25519")
    pins = trusted_fingerprints(None)
    assert actions.verify(stored, run, pins=pins).state == "verified"
    save_registry({key.fpr: {"revoked_at": stamp(NOW)}})
    for held in (None, windows()):  # a caller that passes no windows gets the user's own
        found = actions.verify(stored, run, pins=pins, windows=held)
        assert found.state == "mismatch" and CODE in found.reason


def test_an_attestation_key_must_also_be_a_pinned_one(signed, room, monkeypatch, capsys):
    other = Key(room, "other")
    argv = ("verify", "run.tine", "--pubkey", str(signed.pub), "--pin", other.fpr)
    for extra in ((), ("--attestation", "a.jsonl"), ("--attestation", "a.jsonl", "--offline")):
        assert _tine(monkeypatch, *argv, *extra) == 1
    good = (*argv[:-1], signed.fpr, "--attestation", "a.jsonl")
    assert _tine(monkeypatch, *good) == 0
    line = json.loads((room / "a.jsonl").read_text("utf-8"))
    public = bytes.fromhex(signed.public)
    found = verify_envelope(line, public_key=public, pins=frozenset({other.fpr}))
    assert (found.ok, found.status) == (False, "mismatch") and "not a pinned key" in found.reason
    assert sign_statement and verify_envelope(line, public_key=public).ok


def test_a_bundled_redacted_copy_is_held_to_its_keys_window(signed, monkeypatch, capsys):
    argv = ("bundle", "create", "p.bundle", "heads/main", "--redacted-public", "--repo", "repo")
    assert _tine(monkeypatch, *argv, "--ed25519-key-file", str(signed.path)) == 0
    check = ("bundle", "verify", "p.bundle", "--pubkey", str(signed.pub), "--json")
    assert _tine(monkeypatch, *check) == 0
    save_registry({signed.fpr: {"revoked_at": stamp(NOW)}})
    capsys.readouterr()
    assert _tine(monkeypatch, *check) == 4
    assert CODE in capsys.readouterr().out


#: Modules that may look at a stored block without a verdict, to describe the file.
DESCRIBES = {
    "_artifact_io.py", "_provenance_source.py", "_replay_prompt.py",
    "commands/flow.py", "commands/listing.py",
}  # fmt: skip


def _calls(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {n.func.id if isinstance(n.func, ast.Name) else getattr(n.func, "attr", "")
            for n in ast.walk(tree) if isinstance(n, ast.Call)}  # fmt: skip


def test_no_caller_pairs_a_verdict_with_a_block_it_looked_up_itself():
    package = ROOT / "opentine"
    calls = {p.relative_to(package).as_posix(): _calls(p) for p in package.rglob("*.py")}
    assert {n for n, c in calls.items() if "artifact_signature" in c} <= DESCRIBES
    judges = {n for n, c in calls.items() if "lifecycle_for" in c}
    assert judges == {"_key_lifecycle_verify.py"}
