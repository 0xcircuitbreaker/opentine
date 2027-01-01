"""The README's keyless first run works as written, and its remote commands agree."""

from __future__ import annotations

import re
from pathlib import Path

from opentine import cli

README = (Path(__file__).resolve().parent.parent / "README.md").read_text("utf-8")


def test_the_first_run_works_as_written(monkeypatch, tmp_path: Path, capsys) -> None:
    for name in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    monkeypatch.chdir(tmp_path)
    section = README.split("### A first run with no API key", 1)[1].split("### ", 1)[0]
    exec(re.search(r"```python\n(.*?)```", section, re.S)[1], {})
    commands = re.findall(r"^tine ([^#\n]*first\.tine[^#\n]*)", section, re.M)
    assert len(commands) == 5
    for command in commands:
        try:
            cli.main(command.split())
        except SystemExit as stopped:
            assert not stopped.code, command
    shown = capsys.readouterr().out
    assert "REPRODUCED" in shown and "calculator(expression=6 * 7)" in shown


def test_a_run_without_a_key_stops_as_the_readme_says(monkeypatch, tmp_path, capsys) -> None:
    assert "without a key the command stops\nbefore sending anything" in README
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    try:
        cli.main(["run", "--model", "anthropic", "--prompt", "hi", "--save", "r.tine"])
    except SystemExit as stopped:
        assert stopped.code == 1
    assert "set ANTHROPIC_API_KEY" in capsys.readouterr().err


def test_the_remote_commands_use_one_tenant() -> None:
    section = README.split("## Self-hosted remote", 1)[1].split("\n## ", 1)[0]
    lines = re.findall(r"^tine .*$", section, re.M)
    assert len(lines) == 3 and all("--tenant team" in line for line in lines)
