"""Hook installs: the user's file, its backup, and what status and doctor say about them."""

from __future__ import annotations

import json

import pytest

import opentine.cli as cli
from opentine.repo import Repo

ORIGINAL = '{\n    "theme": "h\u00e9llo \u2713"\n}'.encode()  # four spaces, no final newline


@pytest.fixture
def settings(tmp_path, monkeypatch):
    for name in ("HOME", "USERPROFILE", "CODEX_HOME", "GEMINI_CLI_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    monkeypatch.chdir(tmp_path)
    Repo.init(tmp_path / "proj")
    path = tmp_path / "claude" / "settings.json"
    path.parent.mkdir()
    path.write_bytes(ORIGINAL)
    return path


def _hook(action, *flags):
    cli.main(["hook", action, "--global", "--agent", "claude-code", *flags])


def _install():
    _hook("install", "--repo", "proj")


def test_uninstall_puts_the_original_bytes_back(settings):
    _install()
    assert settings.read_bytes() != ORIGINAL
    _hook("uninstall")
    assert settings.read_bytes() == ORIGINAL


def test_uninstall_keeps_an_edit_made_since(settings):
    _install()
    document = json.loads(settings.read_text(encoding="utf-8"))
    settings.write_text(json.dumps({**document, "flag": True}), encoding="utf-8")
    _hook("uninstall")
    after = json.loads(settings.read_text(encoding="utf-8"))
    assert after == {**json.loads(ORIGINAL), "flag": True}


def test_settings_python_calls_equal_are_not_the_same_settings(settings):
    settings.write_text('{"n": 1}', encoding="utf-8")
    _install()
    document = json.loads(settings.read_text(encoding="utf-8"))
    settings.write_text(json.dumps({**document, "n": True}), encoding="utf-8")
    _hook("uninstall")
    assert json.loads(settings.read_text(encoding="utf-8"))["n"] is True


def test_a_second_install_backs_up_the_file_as_it_is_now(settings, capsys):
    backup = settings.with_name("settings.json.tine-backup")
    _install()
    _hook("uninstall")
    later = b'{"model": "two"}'
    settings.write_bytes(later)
    capsys.readouterr()
    _install()
    assert "backup:" in capsys.readouterr().out and backup.read_bytes() == later
    _hook("uninstall")
    assert "backup:" not in capsys.readouterr().out  # nothing was backed up just now
    assert settings.read_bytes() == later


def test_replacing_our_own_hook_keeps_the_first_backup(settings, capsys):
    _install()
    Repo.init(settings.parent.parent / "other")
    capsys.readouterr()
    _hook("install", "--repo", "other")
    assert "backup:" not in capsys.readouterr().out
    assert settings.with_name("settings.json.tine-backup").read_bytes() == ORIGINAL


def _doctor_row(capsys):
    capsys.readouterr()
    cli.main(["doctor", "--json"])
    rows = json.loads(capsys.readouterr().out)["checks"]
    return next(row for row in rows if row["check"] == "agent-capture")


def test_status_and_doctor_name_the_hooks_that_are_installed(settings, capsys):
    row = _doctor_row(capsys)
    assert row["status"] == "warn" and "claude-code: no hook installed" in row["detail"]
    cli.main(["enable", "--agent", "claude-code", "--repo", "proj"])
    capsys.readouterr()
    cli.main(["hook", "status", "--agent", "claude-code", "--json"])
    agent = json.loads(capsys.readouterr().out)["agents"][0]
    assert agent["state"] == "installed"
    assert agent["events"] == ["UserPromptSubmit", "PostToolUse", "Stop", "SessionEnd"]
    row = _doctor_row(capsys)
    assert row["status"] == "ok" and "claude-code: per-turn capture" in row["detail"]
    _install()
    assert "session-end import and per-turn capture" in _doctor_row(capsys)["detail"]


@pytest.mark.parametrize("argv", [["enable", "--agent", "gemini"], ["hook", "install", "--global"]])
def test_a_missing_repo_names_no_other_command(settings, capsys, argv):
    with pytest.raises(SystemExit):
        cli.main(argv)
    err = capsys.readouterr().err
    assert "pass --repo PATH" in err and "hook install" not in err
