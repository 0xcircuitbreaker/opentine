"""``--json`` of the last leaves that left the fallback wrapper, against their schemas.

Each command is driven for real (no network) and its one JSON document must name
its command, validate against its published schema and carry no wrapped ``output``
text. ``cli_files_schemas.DRIVEN_FILES`` is what tests/test_schemas.py counts as
covered here.
"""

from __future__ import annotations

import base64
import io
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from opentine import Run, RunStatus, StepKind, cli
from opentine import schemas as _schemas
from opentine.repo import Repo
from opentine.schemas import defs_cli_files
from tests.cli_files_schemas import DRIVEN_FILES


def _run(run_id: str = "base0001") -> Run:
    run = Run(id=run_id, model_info="m/1", user_prompt="p")
    run.add_step(StepKind.model, {"text": "a"}, {"text": "ok"}, model_info="m/1")
    run.status = RunStatus.completed
    return run


@pytest.fixture
def room(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for name in ("HOME", "USERPROFILE", "XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR", "HERMES_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home"))
    monkeypatch.setenv("OPENTINE_KEY_PASSPHRASE", "pw")
    monkeypatch.setattr(cli, "RUNS_DIR", Path(".tine_runs"))
    _run().save(tmp_path / "run.tine")
    Repo.init(tmp_path / "repo").put_run(_run(), ref="heads/main")
    return tmp_path


def _tine(capsys, *argv: str) -> tuple[int, str]:
    capsys.readouterr()
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = exc.code or 0
    return code, capsys.readouterr().out


def _json(capsys, command: str, *argv: str, code: int = 0) -> dict:
    status, out = _tine(capsys, *argv, "--json")
    assert status == code, out
    document = json.loads(out)
    assert document["command"] == command and "output" not in document.get("error", {})
    assert _schemas.COMMAND_SCHEMAS[command] == _schemas.detect(document)
    assert _schemas.validate_output(document) == [], document
    return document


def test_every_schema_of_this_family_is_driven_here():
    assert set(defs_cli_files.SCHEMAS) == DRIVEN_FILES


def test_archive(room, capsys):
    made = _json(capsys, "archive", "repo", "archive", "create", "a.tar", "--repo", "repo")
    assert Path(made["path"]).is_file() and made["objects"] > 0
    back = _json(capsys, "archive", "repo", "archive", "restore", "a.tar", "back")
    assert back["objects"] == made["objects"] and back["refs"] == 1


def test_bundle_and_its_unwrapped_default(room, capsys):
    made = _json(capsys, "bundle", "bundle", "create", "b.bundle", "main", "--repo", "repo")
    checked = _json(capsys, "bundle", "bundle", "verify", "b.bundle")
    assert checked["verified"] is True and checked["bundle"] == made["bundle"]
    bare = json.loads(_tine(capsys, "bundle", "verify", "b.bundle")[1])
    assert bare == {k: v for k, v in checked.items() if k not in ("command", "action")}
    Repo.init(room / "other")
    into = _json(capsys, "bundle", "bundle", "import", "b.bundle", "--repo", "other")
    assert into["action"] == "import" and into["updated"]


def test_compress_pack_and_reindex(room, capsys):
    squeezed = _json(capsys, "compress", "repo", "storage", "compress", "run.tine")
    assert squeezed["files"] == 1 and squeezed["bytes_after"] == (room / "run.tine").stat().st_size
    packed = _json(capsys, "pack", "repo", "pack", "-o", "p.pack", "--repo", "repo")
    assert packed["bytes"] == (room / "p.pack").stat().st_size
    (room / ".tine_runs").mkdir()
    _run().save(room / ".tine_runs" / "r.tine")
    assert _json(capsys, "reindex", "repo", "storage", "reindex")["runs"] == 1


def test_evidence(room, capsys):
    folder = _json(capsys, "evidence", "export", "evidence", "run.tine", "-o", "ev")
    assert folder["action"] == "export" and folder["runs"] == 1 and folder["signed"] is False
    page = _json(capsys, "evidence", "evidence", "report", "run.tine", "-o", "r.html")
    assert page["bytes"] == (room / "r.html").stat().st_size and page["ok"] is True


def test_export_carries_the_document_or_names_the_output(room, capsys):
    plain = json.loads(_tine(capsys, "export", "run.tine")[1])
    assert _json(capsys, "export", "export", "run.tine")["document"] == plain
    text = _tine(capsys, "export", "run.tine", "--format", "citation")[1]
    cited = _json(capsys, "export", "export", "run.tine", "--format", "citation")
    assert cited["document"] == text and cited["run_id"] == "base0001"
    wrote = _json(capsys, "export", "export", "run.tine", "-o", "o.json")
    assert wrote["output"] == "o.json" and json.loads((room / "o.json").read_bytes()) == plain
    _json(capsys, "keygen", "keygen", "-o", "k.key")
    signed = _json(capsys, "export", "export", "run.tine", "--format", "intoto", "--key-file",
                   "k.key")  # fmt: skip
    assert signed["document"]["signatures"]


def test_export_push_receipt(room, capsys, monkeypatch):
    from opentine.commands import export_push

    monkeypatch.setattr(export_push, "post", lambda url, body: (200, ""))
    sent = _json(capsys, "export", "export", "run.tine", "--endpoint", "https://c.example")
    assert sent["http_status"] == 200 and sent["spans"] > 0 and sent["format"] == "otlp"


def test_export_html(room, capsys):
    page = _json(capsys, "export html", "export", "html", "run.tine", "-o", "p.html")
    assert page["bytes"] == (room / "p.html").stat().st_size


def test_a_document_on_stdout_ignores_the_output_format_setting(room, capsys, monkeypatch):
    """``tine export RUN > f`` writes the same bytes whatever the user's default is."""
    key = ("keygen", "--hmac", "--stdout")
    for argv in (("export", "run.tine"), ("trust", "timestamp", "data", "run.tine")):
        before = _tine(capsys, *argv)[1]
        monkeypatch.setenv("OPENTINE_OUTPUT", "json")
        assert _tine(capsys, *argv)[1] == before
        assert "hmac key (hex)" in _tine(capsys, *key)[1]
        monkeypatch.delenv("OPENTINE_OUTPUT")


def test_keygen_json_never_holds_a_private_key(room, capsys):
    made = _json(capsys, "keygen", "keygen", "-o", "k.key")
    assert "private" not in made and made["public"] == (room / "k.key.pub").read_text().strip()
    for kind in ((), ("--hmac",)):
        code, out = _tine(capsys, "keygen", "--stdout", "--json", *kind)[:2]
        assert code == 2 and "--json never holds a private key" in out
        assert not re.search("[0-9a-f]{64}", out)
    assert _json(capsys, "keygen", "keygen", "--hmac", "-o", "h.key")["algorithm"] == "hmac-sha256"


def test_migrate(room, capsys, monkeypatch):
    from opentine._format_v4 import write_format

    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")  # the digest covers the time
    with write_format(2):
        _run().save(room / "old.tine")
    dry = _json(capsys, "migrate", "migrate", "old.tine", "--dry-run")
    assert dry["dry_run"] and dry["changed"] and "path" not in dry
    done = _json(capsys, "migrate", "migrate", "old.tine")
    assert Path(done["path"]).is_file() and done["digest"] == dry["digest"]
    again = _json(capsys, "migrate", "migrate", done["path"])
    assert again["changed"] is False
    two = _json(capsys, "migrate", "migrate", "old.tine", "--to", "2")
    assert two["changed"] is False


def test_enable_and_disable(room, capsys):
    argv = ("--agent", "claude-code")
    dry = _json(capsys, "enable", "enable", *argv, "--repo", "repo", "--dry-run")
    assert dry["agents"][0]["state"] == "preview" and dry["agents"][0]["diff"]
    on = _json(capsys, "enable", "enable", *argv, "--repo", "repo")
    assert on["agents"][0]["state"] == "enabled" and "capture_trusted" in on
    off = _json(capsys, "disable", "disable", *argv)
    assert off["agents"][0]["state"] == "restored" and off["ok"] is True


def test_hook(room, capsys):
    argv = ("--global", "--agent", "claude-code", "--agent", "hermes")
    dry = _json(capsys, "hook", "hook", "install", *argv, "--repo", "repo", "--dry-run")
    assert [row["state"] for row in dry["agents"]] == ["preview", "manual"]
    done = _json(capsys, "hook", "hook", "install", *argv, "--repo", "repo")
    assert done["agents"][0]["state"] == "installed" and done["agents"][1]["snippet"]
    status = _json(capsys, "hook", "hook", "status", "--agent", "claude-code")
    assert status["agents"][0]["events"]
    gone = _json(capsys, "hook", "hook", "uninstall", "--global", "--agent", "claude-code")
    assert gone["agents"][0]["state"] == "removed"
    Path(done["agents"][0]["path"]).write_text("not json", encoding="utf-8")
    bad = _json(capsys, "hook", "hook", "status", "--agent", "claude-code", code=1)
    assert bad["agents"][0]["state"] == "refused" and bad["ok"] is False


def test_plugins_export(room, capsys):
    made = _json(capsys, "plugins export", "plugins", "export", "plug", "--repo", "repo")
    assert made["files"] > 0 and made["duplicate_hook"] is False


@pytest.mark.parametrize("kind", ["image", "speech", "transcribe"])
def test_media(room, capsys, monkeypatch, kind):
    from opentine.commands import media

    outputs = [SimpleNamespace(data=b"x", content_type="image/png")]

    async def call(args):
        return SimpleNamespace(outputs=outputs, provider="openai", model="m", cost=0.5,
                               billing={"status": "estimated"}, text="hello")  # fmt: skip

    monkeypatch.setattr(media, "_call", call)
    made = _json(capsys, "media", "media", kind, "input")
    assert made["cost"] == 0.5 and all(Path(path).is_file() for path in made["paths"])
    assert (made.get("text") == "hello") is (kind == "transcribe")


def test_git_push_runs(room, capsys, monkeypatch):
    from opentine import _git_push_sync

    monkeypatch.setattr(_git_push_sync, "transcript_remote", lambda cwd, url: url)
    monkeypatch.setattr(_git_push_sync, "sync", lambda *a: {"pushed": ["r1"], "missing": []})
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    sent = _json(capsys, "git push-runs", "git", "push-runs", "origin", "https://g.example/r")
    assert sent["pushed"] == ["r1"] and sent["remote"] == "https://g.example/r"


def test_remote_login_never_prints_the_token(room, capsys, monkeypatch):
    from opentine.commands import remote_login

    _tine(capsys, "remote", "--repo", "repo", "add", "o", "https://tine.example/r")
    monkeypatch.setattr(remote_login, "discover", lambda *a: {})
    monkeypatch.setattr(remote_login, "device_flow", lambda *a: {"id_token": "sekret-token"})
    done = _json(capsys, "remote login", "remote", "--repo", "repo", "login", "o", "--issuer",
                 "https://id.example", "--client-id", "c")  # fmt: skip
    assert Path(done["token_file"]).is_file() and "sekret-token" not in json.dumps(done)


def test_serve_admin(room, capsys, monkeypatch):
    monkeypatch.setenv("TINE_KMS_KEY", base64.b64encode(b"\x11" * 32).decode())
    from opentine.remote._admin import AdminResult, RemoteAdmin
    from opentine.remote.backend import SQLiteBackend
    from opentine.remote.security import LocalKeyProvider

    (room / "srv").mkdir()
    SQLiteBackend(room / "srv" / "metadata.sqlite3",
                  audit_key=LocalKeyProvider.from_env().derive_audit_key())  # fmt: skip
    serve = ("serve", "--root", "srv")
    assert _json(capsys, "serve refs", *serve, "refs")["refs"] == {}
    bare = json.loads(_tine(capsys, *serve, "refs")[1])
    assert bare == {"refs": {}}
    oid = "blob:sha256:" + "a" * 64
    assert _json(capsys, "serve associations", *serve, "associations", oid)["associations"] == []
    monkeypatch.setattr(RemoteAdmin, "delete_objects", lambda self, tenant, oids, dry_run: (
        AdminResult("admin_delete_objects", tenant, dry_run, tuple(oids))))  # fmt: skip
    for verb, more in (("purge", ()), ("delete-objects", (oid,)), ("reseal", ("--to", "aes4"))):
        _json(capsys, f"serve {verb}", *serve, verb, *more, "--dry-run")
    gone = _json(capsys, "serve delete-ref", *serve, "delete-ref", "heads/none", code=1)
    assert gone["deleted"] is False


def test_serve_check_vsas(room, capsys, monkeypatch):
    monkeypatch.setenv("TINE_KMS_KEY", base64.b64encode(b"\x11" * 32).decode())
    from opentine._utc import rfc3339_utc
    from opentine.intoto import sign_statement
    from opentine.remote._vsa import build_vsa, directory_sink
    from opentine.remote.backend import SQLiteBackend
    from opentine.remote.interfaces import AuditEvent
    from opentine.remote.security import LocalKeyProvider

    for name, seed in (("old.key", "11"), ("new.key", "22")):
        (room / name).write_text(seed * 32, encoding="utf-8")
        (room / name).chmod(0o600)
    index = SQLiteBackend(room / "srv" / "metadata.sqlite3",
                          audit_key=LocalKeyProvider.from_env().derive_audit_key())  # fmt: skip
    oid, when = "run:sha256:" + "a" * 64, rfc3339_utc(1_767_225_600)
    move = {"expected_old": None, "name": "heads/main", "new": oid}
    index.append(AuditEvent("1", when, "acme", "dev", "update_ref", "ok", move))
    statement = build_vsa("acme", "heads/main", oid, ["L"], time_verified=when)
    directory_sink(room / "vsa")("acme", sign_statement(statement, "11" * 32))
    check = ("repo", "serve", "--root", "srv", "check-vsas", "--vsa-dir", "vsa")
    key = ("--vsa-signing-key", "old.key")
    done = _json(capsys, "serve check-vsas", *check, *key, "-o", "new", "--key-file", "new.key")
    assert done["ok"] is True and done["signed"]["written"] == 1
    assert _tine(capsys, *check, *key)[0] == 0
    unsure = _json(capsys, "serve check-vsas", *check, code=1)
    assert unsure["counts"]["undetermined"] == 1 and "signed" not in unsure


def test_timestamp_and_verify_report(room, capsys, monkeypatch):
    from opentine import _timestamp_sidecar, _tsp, _verify_report_sign

    bound = _tine(capsys, "trust", "timestamp", "data", "run.tine")[1]
    data = _json(capsys, "timestamp data", "trust", "timestamp", "data", "run.tine")
    assert data["bound"] == bound
    import hashlib
    from datetime import UTC, datetime

    token = SimpleNamespace(hash_oid=next(iter(_tsp.HASHES)), hash_name="sha256",
                            imprint=hashlib.sha256(bound.encode()).digest(),
                            gen_time=datetime(2026, 1, 1, tzinfo=UTC))  # fmt: skip
    monkeypatch.setattr(_tsp, "parse", lambda raw: token)
    monkeypatch.setattr(_timestamp_sidecar, "attach", lambda *a: True)
    (room / "t.tsr").write_bytes(b"token")
    put = _json(capsys, "timestamp attach", "trust", "timestamp", "attach", "run.tine", "t.tsr")
    assert put["added"] is True and put["gen_time"].startswith("2026-01-01")

    _json(capsys, "keygen", "keygen", "-o", "k.key")
    _tine(capsys, "verify", "run.tine", "--offline", "--report", "rep.json", "--sign-key", "k.key")
    report = _json(capsys, "verify-report data", "trust", "verify-report", "data", "rep.json")
    assert report["bound"] == _tine(capsys, "trust", "verify-report", "data", "rep.json")[1]
    monkeypatch.setattr(_verify_report_sign, "attach", lambda doc, raw: doc)
    done = _json(capsys, "verify-report attach", "trust", "verify-report", "attach", "rep.json",
                 "t.tsr")  # fmt: skip
    assert done["bound"] == report["bound"]


def test_trust_policy(room, capsys):
    base, pin = ("trust", "policy"), "sha256:" + "a" * 64
    made = _json(capsys, "trust policy", *base, "set", "team", "--pin", pin)
    assert made["action"] == "set" and made["default"] is False
    assert _json(capsys, "trust policy", *base, "default", "team")["default"] == "team"
    assert _json(capsys, "trust policy", *base, "default")["default"] == "team"
    assert _json(capsys, "trust policy", *base, "list")["policies"]["team"] == made["policy"]
    assert _json(capsys, "trust policy", *base, "rm", "team")["default"] is None


@pytest.mark.parametrize("group", ["budget", "custody", "monitor", "organism"])
def test_json_leaves_a_hook_gates_answer_alone(group, room, capsys, monkeypatch):
    """The agent reads the gate's own JSON: ``--json`` must not wrap or change it."""
    argv = {
        "budget": ("budget", "gate", "loop:x", "--key-file", "k", "--repo", "repo"),
        "monitor": ("monitor", "gate", "--config", "m", "--key-file", "k", "--repo", "repo"),
    }
    line = argv.get(group, (group, "gate", "--repo", "repo"))
    answers = []
    for extra in ((), ("--json",)):
        monkeypatch.setattr(
            sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"{}"), read=lambda: "")
        )
        answers.append(_tine(capsys, *line, *extra))
    assert answers[0] == answers[1] and "exit_code" not in answers[1][1]
    json.loads(answers[1][1])


def test_branch(room, capsys):
    on = ("--repo", "repo")
    made = _json(capsys, "branch", "repo", "branch", "b1", *on)
    assert made["action"] == "create" and made["ref"] == "heads/b1" and made["old"] is None
    moved = _json(capsys, "branch", "repo", "branch", "b1", "-f", *on)
    assert moved["action"] == "move" and moved["old"] == made["run_id"]
    assert "heads/b1" in _json(capsys, "branch", "repo", "branch", *on)["branches"]
    gone = _json(capsys, "branch", "repo", "branch", "-d", "b1", *on)
    assert gone["action"] == "delete" and gone["old"] == made["run_id"]


def test_tag(room, capsys):
    on = ("--repo", "repo")
    made = _json(capsys, "tag", "repo", "tag", "v1", *on)
    assert _json(capsys, "tag", "repo", "tag", "--list", *on)["tags"] == {"v1": made["run_id"]}
    gone = _json(capsys, "tag", "repo", "tag", "-d", "v1", *on)
    assert (gone["action"], gone["tag"], gone["run_id"]) == ("delete", "v1", made["run_id"])
    assert _json(capsys, "tag", "tag", "run.tine", "--list")["tags"] == []


def test_config(room, capsys):
    line = ("repo", "config")
    on = ("--repo", "repo")
    put = _json(capsys, "config", *line, "user.name", "bob", *on)
    assert (put["action"], put["value"], put["changed"]) == ("set", "bob", True)
    assert _json(capsys, "config", *line, "user.name", *on)["value"] == "bob"
    assert _json(capsys, "config", *line, "--list", *on)["config"] == {"user.name": "bob"}
    assert len(_json(capsys, "config", *line, "--trust", *on)["digest"]) >= 64
    assert _json(capsys, "config", *line, "user.name", "--unset", *on)["changed"] is True
    assert _json(capsys, "config", *line, "user.name", "--unset", *on)["changed"] is False
    put = _json(capsys, "config", "config", "set", "output.format", "text")
    assert put["action"] == "set" and put["value"] == "text"
    assert _json(capsys, "config", "config", "unset", "output.format")["action"] == "unset"


def test_cost_export(room, capsys, monkeypatch):
    from opentine import _cost_export

    monkeypatch.setattr(_cost_export, "otlp_metrics", lambda run: {"resourceMetrics": []})
    _json(capsys, "keygen", "keygen", "-o", "k.key")
    line = ("cost", "run.tine", "--otlp")
    wrote = _json(capsys, "cost export", *line, "c.json", "--statement", "s.json", "--key-file",
                  "k.key")  # fmt: skip
    assert wrote["otlp"] == {"path": "c.json"} and wrote["statement"] == {"path": "s.json"}
    held = _json(capsys, "cost export", *line, "-")["otlp"]["document"]
    assert held == json.loads((room / "c.json").read_bytes()) == {"resourceMetrics": []}
    status, out = _tine(capsys, *line, "-", "--verify-statement", "s.json", "--json")
    checked = json.loads(out)
    assert status == 0 and checked["ok"] is True and checked["otlp"]["document"] == held


def test_actions_sign(room, capsys):
    _json(capsys, "keygen", "keygen", "-o", "k.key")
    made = _json(capsys, "actions sign", "agent", "actions", "run.tine", "--sign",
                 "--ed25519-key-file", "k.key")  # fmt: skip
    assert made["run_id"] == "base0001" and Path(made["path"]).is_file()


def test_push_runs_says_what_failed(room, capsys, monkeypatch):
    from opentine import _git_push_sync

    def sync(*_args):
        raise ValueError("no runs source configured")

    monkeypatch.setattr(_git_push_sync, "transcript_remote", lambda cwd, url: url)
    monkeypatch.setattr(_git_push_sync, "sync", sync)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    sent = _json(capsys, "git push-runs", "git", "push-runs", "origin", "https://g.example/r")
    assert sent["failed"] == "no runs source configured" and sent["pushed"] == []


def test_migrate_spells_a_version_one_way_and_names_a_refusal(room, capsys):
    from opentine._format_v4 import write_format

    with write_format(2):
        _run().save(room / "old.tine")
    up = _json(capsys, "migrate", "migrate", "old.tine", "--dry-run")
    same = _json(capsys, "migrate", "migrate", "old.tine", "--to", "2")
    assert (up["from"], up["to"]) == ("2", "4") and (same["from"], same["to"]) == ("2", "2")
    assert "refused" not in same
    down = _json(capsys, "migrate", "migrate", "run.tine", "--to", "2")
    assert (down["from"], down["to"], down["changed"]) == ("5", "2", False)
    assert down["refused"] == "v4 is never rewritten as v2"


def test_a_command_that_ignores_json_still_prints_an_object(capsys, monkeypatch):
    """The backstop of ``run_with_json``; the suite's guard fails on any command that needs it."""
    from argparse import Namespace

    from opentine.commands import json_fallback

    # tests/_schema_guard.py watches every test through this name; step past it.
    monkeypatch.setattr(json_fallback, "not_json", json_fallback.not_json.__wrapped__)
    for text in ("Deleted heads/b1\n", ""):
        args = Namespace(command="x", json=True)
        json_fallback.run_with_json(args, lambda t=text: print(t, end=""))
        shown = json.loads(capsys.readouterr().out)
        assert shown == {"command": "x", "exit_code": 0, "output": text}
