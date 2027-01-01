"""The session-end hook imports the session that ended, not the newest log on disk."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys

import pytest

import opentine.cli as cli
from opentine._plugin_bundle import hooks
from opentine.commands.hook_agents import AGENTS, MARKER, command, without_ours
from opentine.commands.import_hook_event import MAX_EVENT_BYTES, ended_session, read_event
from opentine.repo import Repo

A = "aaaaaaaa-1111-4111-8111-111111111111"
B = "bbbbbbbb-2222-4222-8222-222222222222"
CLAUDE = "claude-code-transcript"


def _session(path, session, when):
    row = {"type": "user", "uuid": "u", "sessionId": session,
           "message": {"role": "user", "content": f"question {session[:1]}"}}  # fmt: skip
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(row) + "\n", encoding="utf-8")
    os.utime(path, (when, when))
    return path


@pytest.fixture
def home(tmp_path, monkeypatch):
    for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    folder = tmp_path / "claude_config_dir" / "projects" / "p"
    _session(folder / f"{A}.jsonl", A, 1_700_000_000)
    _session(folder / f"{B}.jsonl", B, 1_700_000_100)  # newer: another session, still open
    return folder


def _event(folder, session, **extra):
    return {"session_id": session, "transcript_path": str(folder / f"{session}.jsonl"),
            "hook_event_name": "SessionEnd", **extra}  # fmt: skip


def _question(repo):
    return Repo.open(repo).load_run("heads/main").steps[0].inputs["text"]


def test_the_installed_command_imports_the_session_its_event_names(home, tmp_path):
    repo = Repo.init(tmp_path / "repo").path
    done = subprocess.run(
        command(AGENTS["claude-code"], repo), shell=True, check=False, capture_output=True,
        input=json.dumps(_event(home, A)).encode(), cwd=tmp_path,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert _question(repo) == "question a"


def test_the_exported_plugin_imports_the_session_its_event_names(home, tmp_path):
    repo = Repo.init(tmp_path / "repo").path
    hook = hooks(repo)["hooks"]["SessionEnd"][0]["hooks"][0]
    done = subprocess.run([hook["command"], *hook["args"]], check=False, capture_output=True,
                          input=json.dumps(_event(home, A)).encode(), cwd=tmp_path)  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert _question(repo) == "question a"


@pytest.mark.skipif(os.name == "nt", reason="a POSIX shell line")
def test_the_background_hook_still_gets_the_event(tmp_path, monkeypatch):
    import fcntl

    from opentine.commands import hook_agents

    code = "import os, sys; os.write(int(os.environ['DONE']), sys.stdin.buffer.read())"
    monkeypatch.setattr(hook_agents, "_tine", lambda: [sys.executable, "-c", code])
    line = command(AGENTS["codex"], tmp_path)
    reader, writer = os.pipe()
    high = fcntl.fcntl(writer, fcntl.F_DUPFD, 20)
    os.close(writer)
    monkeypatch.setenv("DONE", str(high))
    subprocess.run(line, shell=True, input=b'{"session_id": "x"}', check=True,
                   pass_fds=(high,))  # fmt: skip
    os.close(high)
    with os.fdopen(reader, "rb") as stream:  # ends when the background command does
        assert stream.read() == b'{"session_id": "x"}'


def test_the_transcript_path_must_be_inside_the_session_folder(home, tmp_path):
    outside = _session(tmp_path / "elsewhere" / f"{A}.jsonl", A, 1_700_000_200)
    event = _event(home, A, transcript_path=str(outside))
    assert ended_session(CLAUDE, event) == str((home / f"{A}.jsonl").resolve())  # by session_id
    dotted = home / ".." / ".." / ".." / "elsewhere" / f"{A}.jsonl"
    for path in (str(outside), str(dotted)):
        with pytest.raises(ValueError, match="no log in the default location"):
            ended_session(CLAUDE, {"transcript_path": path})
    with pytest.raises(ValueError, match="no log"):  # Codex may not name a Claude Code log
        ended_session("codex-session", _event(home, A))


def test_a_link_out_of_the_session_folder_is_not_followed(home, tmp_path):
    outside = _session(tmp_path / "elsewhere" / "x.jsonl", A, 1_700_000_200)
    link = home / "link.jsonl"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("no symlinks here")
    with pytest.raises(ValueError, match="no log"):
        ended_session(CLAUDE, {"transcript_path": str(link)})


def test_the_newest_log_is_used_only_when_no_session_is_named(home):
    newest = str(home / f"{B}.jsonl")
    assert ended_session(CLAUDE, {}) == newest
    assert ended_session(CLAUDE, {"hook_event_name": "SessionEnd"}) == newest
    for session in ("cccccccc-3333-4333-8333-333333333333", "a", "x" * 5000):
        with pytest.raises(ValueError, match="no log"):
            ended_session(CLAUDE, {"session_id": session})


def test_a_gemini_log_is_found_by_the_start_of_its_session_id(tmp_path, home):
    chats = tmp_path / "gemini_cli_home" / ".gemini" / "tmp" / "h" / "chats"
    wanted = _session(chats / "session-2026-01-01T00-00-aaaaaaaa.jsonl", A, 1_700_000_000)
    _session(chats / "session-2026-01-01T00-01-bbbbbbbb.jsonl", B, 1_700_000_100)
    assert ended_session("gemini-session", {"session_id": A}) == str(wanted)


def test_a_session_that_wrote_no_log_imports_nothing(home, tmp_path, monkeypatch, capsys):
    repo = Repo.init(tmp_path / "repo").path
    event = _event(home, "dddddddd-4444-4444-8444-444444444444")
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(event).encode())))
    cli.main(["import", *"latest --from-default-location --session-from-stdin".split(),
              "--format", CLAUDE, "--repo", str(repo)])  # fmt: skip
    assert "nothing to import" in capsys.readouterr().err
    assert Repo.open(repo).list_refs() == {}


def test_stdin_is_bounded_and_a_terminal_is_not_read(monkeypatch):
    class Terminal(io.StringIO):
        def isatty(self):
            return True

        def read(self, *_):
            raise AssertionError("waited for a terminal")

    monkeypatch.setattr(sys, "stdin", Terminal())
    assert read_event() == {}
    monkeypatch.setattr(sys, "stdin", None)
    assert read_event() == {}
    assert read_event(io.BytesIO(b"")) == {} == read_event(io.BytesIO(b"[1]"))
    with pytest.raises(ValueError, match="over"):
        read_event(io.BytesIO(b" " * (MAX_EVENT_BYTES + 1)))
    with pytest.raises(ValueError, match="not valid JSON"):
        read_event(io.BytesIO(b"{"))


def test_hooks_of_earlier_releases_are_still_ours(tmp_path):
    for line in (f"/x/tine {MARKER} --format {CLAUDE} --repo /r",
                 f"(/x/tine {MARKER} --format codex-session --repo /r >/dev/null 2>&1 &)",
                 command(AGENTS["codex"], tmp_path)):  # fmt: skip
        document = {"hooks": {"SessionEnd": [{"hooks": [{"type": "command", "command": line}]}]}}
        assert without_ours(document) == ({}, 1)


def test_a_log_in_a_linked_project_folder_is_not_imported(home, tmp_path):
    session = "eeeeeeee-5555-4555-8555-555555555555"
    outside = _session(tmp_path / "elsewhere" / f"{session}.jsonl", session, 1_700_000_200)
    try:
        (home.parent / "linked").symlink_to(outside.parent, target_is_directory=True)
    except OSError:
        pytest.skip("no symlinks here")
    linked = str(home.parent / "linked" / outside.name)
    for event in ({"session_id": session}, {"session_id": session, "transcript_path": linked}):
        with pytest.raises(ValueError, match="no log"):
            ended_session(CLAUDE, event)
    assert ended_session(CLAUDE, {}) == str(home / f"{B}.jsonl")  # not the newer one outside
    for name in (A, B):
        (home / f"{name}.jsonl").unlink()
    with pytest.raises(ValueError, match="no agent session logs"):
        ended_session(CLAUDE, {})


@pytest.mark.parametrize("value", [12345678, ["x"], {"id": A}, 0, False])
def test_an_unreadable_session_id_is_not_the_newest_session(home, value):
    for key in ("session_id", "transcript_path"):
        with pytest.raises(ValueError, match="no log"):
            ended_session(CLAUDE, {key: value})
    assert ended_session(CLAUDE, {"session_id": None, "transcript_path": ""}) is not None
