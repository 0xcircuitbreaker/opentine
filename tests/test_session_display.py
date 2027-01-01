"""Captured and imported sessions read as sessions: names, text, models, ids and lookups."""

from __future__ import annotations

import json

import pytest

import opentine.cli as cli
from opentine import mcp_server
from opentine._hook_protocol import normalize, record
from opentine.core import Run, StepKind, short_id
from opentine.repo import Repo

MODEL = "claude-sonnet-4-5"


@pytest.fixture
def work(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "300")
    Repo.init(tmp_path)
    usage = {"input_tokens": 1, "output_tokens": 1}
    content = [{"type": "text", "text": "on it"},
               {"type": "tool_use", "id": "t1", "name": "Bash",
                "input": {"command": "git push", "note": "n" * 5000}}]  # fmt: skip
    rows = [
        {"type": "user", "uuid": "u1", "message": {"role": "user", "content": "push it"}},
        {"type": "assistant", "uuid": "a1",
         "message": {"id": "m1", "model": MODEL, "content": content, "usage": usage}},
        {"type": "user", "uuid": "r1", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]}},
    ]  # fmt: skip
    stamp = {"sessionId": "11111111-1111-4111-8111-111111111111"}
    lines = [json.dumps({**row, **stamp}) for row in rows]
    (tmp_path / "s.jsonl").write_text("\n".join(lines), encoding="utf-8")
    return tmp_path


def _out(capsys, *argv):
    capsys.readouterr()
    cli.main(list(argv))
    return capsys.readouterr().out


def test_show_names_the_tools_text_and_model_of_an_import(work, capsys):
    cli.main(["import", "s.jsonl", "--repo", "."])
    shown = _out(capsys, "show", "heads/main")
    assert f"model={MODEL}" in shown and '"on it"' in shown and "Bash(command=git push" in shown
    flat = "".join(filter(str.isalnum, shown))  # without the tree's line breaks
    assert "n" * 300 in flat and "n" * 301 not in flat


def test_show_names_the_tools_and_text_of_a_capture(work, capsys):
    base = {"session_id": "s1"}
    for extra in (
        {"hook_event_name": "UserPromptSubmit", "prompt": "hello"},
        {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}},
        {"hook_event_name": "Stop", "last_assistant_message": "listed"},
    ):
        done = record(Repo.open(work), normalize({**base, **extra}), "claude-code")
    shown = _out(capsys, "show", done["ref"])
    assert '"hello"' in shown and "Bash(command=ls)" in shown and '"listed"' in shown


def test_mcp_text_has_the_model_and_the_reply(work):
    cli.main(["import", "s.jsonl", "--save", "r.tine"])
    text = mcp_server.format_run_for_llm(Run.load(work / "r.tine"))
    assert f"Model: {MODEL}" in text and ": on it" in text and "{}" not in text


def test_mcp_finds_a_saved_run_by_the_id_it_lists(work):
    runs = work / "runs"
    cli.main(["import", "s.jsonl", "--save", "runs/session.tine"])
    listed = mcp_server.list_run_summaries(runs)[0]
    assert listed["model"] == MODEL
    for name in (listed["id"], short_id(listed["id"]), listed["path"]):
        assert mcp_server.find_run(name, runs).name == "session.tine"
    for name in ("run:sha256:" + "0" * 64, "run:sha256:", listed["id"][:-1], ""):
        with pytest.raises(FileNotFoundError):
            mcp_server.find_run(name, runs)
    (runs / "copy.tine").write_bytes((runs / "session.tine").read_bytes())
    with pytest.raises(ValueError, match="2 saved files hold"):
        mcp_server.find_run(listed["id"], runs)


def test_mcp_id_lookup_reads_no_more_than_a_listing(work, monkeypatch):
    cli.main(["import", "s.jsonl", "--save", "runs/session.tine"])
    run_id = mcp_server.list_run_summaries(work / "runs")[0]["id"]
    monkeypatch.setattr(mcp_server, "MAX_MCP_SUMMARY_BYTES", 10)
    with pytest.raises(FileNotFoundError):
        mcp_server.find_run(run_id, work / "runs")


def test_who_blame_and_audit_print_ids_that_name_the_run(work, capsys):
    cli.main(["import", "s.jsonl", "--repo", "."])
    repo = Repo.open(work)
    run_id = repo.load_run("heads/main").id
    short = short_id(run_id)
    assert short in _out(capsys, "agent", "who", "--repo", ".")
    assert short in _out(capsys, "agent", "who", "--repo", ".", "--list")
    (work / "p.toml").write_text('[[rule]]\nid = "g"\nprogram = "git"\n', encoding="utf-8")
    capsys.readouterr()
    with pytest.raises(SystemExit):
        cli.main(["agent", "audit", "--policy", "p.toml", "--repo", "."])
    assert short in capsys.readouterr().out
    done = record(repo, normalize({"session_id": "w", "hook_event_name": "PostToolUse",
                  "tool_name": "Write", "tool_input": {"file_path": "new.py", "content": "x\n"}}),
                  "claude-code")  # fmt: skip
    step = repo.load_run(done["ref"]).steps[0]
    (work / "new.py").write_text("x\n", encoding="utf-8")
    assert f"({short_id(step.id)})" in _out(capsys, "agent", "blame", "new.py:1", "--repo", ".")


def test_a_served_step_names_the_recorded_step():
    from opentine._mixed_replay import SERVED
    from opentine.commands.replay_mixed import step_mark

    run = Run(run_id="r", model_info="m")
    claim = {SERVED: {"source_step": "event:sha256:" + "ab" * 32}}
    step = run.add_step(StepKind.tool, {"name": "read"}, tool_info=claim)
    assert step_mark(step) == "  [served from abababababab]"


def test_the_plugin_skills_read_the_repository_the_plugin_records_into():
    from opentine._plugin_bundle import SKILLS

    assert '`source: "repo"`' in SKILLS["tine-actions"][1]
    assert "exported for" in SKILLS["tine-runs"][0]
