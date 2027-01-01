"""Tool calls keep their name and arguments whichever capture recorded them."""

from __future__ import annotations

import json

import pytest

import opentine.cli as cli
from opentine._actions import extract_actions, extract_calls
from opentine._actions_calls import as_arguments
from opentine.graph import Run, StepKind
from opentine.repo import Repo
from opentine.trace.recorder import Recorder
from opentine.trace.schema import TraceEvent

GHP = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
POLICY = '[[rule]]\nid = "no-git"\nprogram = "git"\n'


def _claude(tmp_path, command="git push origin main"):
    usage = {"input_tokens": 1, "output_tokens": 1}
    calls = [
        {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": command}},
        {"type": "tool_use", "id": "t2", "name": "Read", "input": {"file_path": "secret.txt"}},
    ]
    rows = [
        {"type": "user", "uuid": "u1", "message": {"role": "user", "content": "push it"}},
        {"type": "assistant", "uuid": "a1", "message": {
            "id": "m1", "model": "claude-sonnet-4-5", "content": calls, "usage": usage}},
        *({"type": "user", "uuid": f"r{n}", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": f"t{n}", "content": "ok"}]}} for n in (1, 2)),
    ]  # fmt: skip
    path = tmp_path / "s.jsonl"
    stamp = {"sessionId": "11111111-1111-4111-8111-111111111111"}
    path.write_text("\n".join(json.dumps({**row, **stamp}) for row in rows), encoding="utf-8")
    return path


def _codex(tmp_path):
    rows = [
        ("session_meta", {"id": "c1"}),
        ("response_item", {"type": "function_call", "call_id": "k1", "name": "shell",
                           "arguments": json.dumps({"command": ["bash", "-lc", "git push"]})}),
        ("response_item", {"type": "function_call_output", "call_id": "k1", "output": "ok"}),
        ("response_item", {"type": "custom_tool_call", "call_id": "k2", "name": "apply_patch",
                           "input": "*** Begin Patch\n*** Add File: new.py\n+x\n*** End Patch"}),
        ("response_item", {"type": "custom_tool_call_output", "call_id": "k2", "output": "ok"}),
    ]  # fmt: skip
    path = tmp_path / "rollout-1.jsonl"
    lines = [json.dumps({"type": kind, "payload": payload}) for kind, payload in rows]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Repo.init(tmp_path)
    (tmp_path / "pol.toml").write_text(POLICY, encoding="utf-8")
    return tmp_path


def _audit(capsys, *flags):
    capsys.readouterr()
    code = 0
    try:
        cli.main(["agent", "audit", "--policy", "pol.toml", "--repo", ".", "--json", *flags])
    except SystemExit as exc:
        code = exc.code
    return code, json.loads(capsys.readouterr().out)


def _listed(capsys, *filters):
    capsys.readouterr()
    cli.main(["agent", "who", *filters, "--repo", ".", "--list", "--json"])
    return json.loads(capsys.readouterr().out)["actions"]


@pytest.mark.parametrize("source", [_claude, _codex])
def test_audit_sees_the_command_of_an_imported_session(repo, capsys, source):
    cli.main(["import", str(source(repo)), "--repo", "."])
    code, body = _audit(capsys)
    assert code == 1 and [v["rule"] for v in body["violations"]] == ["no-git"]
    assert body["coverage"]["unreadable_calls"] == 0


def test_imported_paths_are_found(repo, capsys):
    cli.main(["import", str(_claude(repo)), "--repo", "."])
    cli.main(["import", str(_codex(repo)), "--repo", "."])
    assert [a["tool"] for a in _listed(capsys, "--path", "secret.txt")] == ["Read"]
    assert [a["written"] for a in _listed(capsys, "--path", "new.py")] == [["new.py"]]


def test_a_captured_call_keeps_its_name(repo, capsys):
    from opentine._hook_protocol import normalize, record

    store = Repo.open(repo)
    payload = {
        "session_id": "s9",
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git push"},
        "tool_response": {"stdout": "ok"},
    }
    done = record(store, normalize(payload), "claude-code")
    assert store.load_run(done["ref"]).steps[0].inputs["name"] == "Bash"
    assert _audit(capsys)[1]["violations"][0]["action"]["command"] == "git push"


def test_a_call_named_only_as_the_actor_is_read(repo, capsys):
    """What per-turn capture recorded before the name was kept in the inputs."""
    recorder = Recorder.start(Repo.open(repo), ref="heads/main", capture=False)
    recorder.append(TraceEvent(kind="tool", timestamp=1.0, trace_id="t", span_id="a", actor="Bash",
                               inputs={"input": {"command": "git push"}}))  # fmt: skip
    recorder.finalize("completed")
    assert _audit(capsys)[1]["violations"][0]["action"]["tool"] == "Bash"


def test_audit_reports_calls_it_could_not_read(repo, capsys):
    recorder = Recorder.start(Repo.open(repo), ref="heads/main", capture=False)
    for span, inputs in (("a", {"name": "Bash"}), ("b", {"input": {"command": "git push"}})):
        recorder.append(
            TraceEvent(kind="tool", timestamp=1.0, trace_id="t", span_id=span, inputs=inputs)
        )
    recorder.finalize("completed")
    code, body = _audit(capsys)
    assert (code, body["partial"], body["coverage"]["unreadable_calls"]) == (1, True, 2)
    assert _audit(capsys, "--allow-partial")[0] == 0
    with pytest.raises(SystemExit):
        cli.main(["agent", "audit", "--policy", "pol.toml", "--repo", "."])
    shown = " ".join(capsys.readouterr().out.split())
    assert "not every action could be checked" in shown and "2 tool call(s) were recorded" in shown
    oid = Repo.open(repo).read_ref("heads/main")
    assert f"These calls are in {oid.rpartition(':')[2][:12]}; pass --allow-partial" in shown


def test_recovered_arguments_are_redacted(repo, capsys):
    cli.main(
        ["import", str(_claude(repo, f"git push https://u:{GHP}@github.com/x")), "--repo", "."]
    )
    found = _listed(capsys, "--tool", "Bash")
    assert "git" in found[0]["programs"] and GHP not in json.dumps(found)
    run = Run(run_id="r", model_info="m")  # a file whose writer redacted nothing
    text = json.dumps({"command": f"curl -H 'Authorization: token {GHP}' x"})
    run.add_step(StepKind.tool, {"name": "shell", "arguments": text})
    actions, _, _ = extract_calls(run)
    assert GHP not in json.dumps([a.to_dict() for a in actions]) and "curl" in actions[0].programs


def test_importing_the_same_session_again_keeps_the_run(repo, capsys):
    source = str(_claude(repo))
    cli.main(["import", source, "--repo", "."])
    first = dict(Repo.open(repo).list_refs())
    # The run is stored as releases before this one stored it: a tool step repeats
    # only a file tool's arguments, so a run imported then is found again now.
    run = Repo.open(repo).load_run("heads/main")
    assert "arguments" not in next(s for s in run.steps if s.inputs.get("name") == "Bash").inputs
    capsys.readouterr()
    cli.main(["import", source, "--repo", "."])
    assert "already imported" in capsys.readouterr().out
    assert dict(Repo.open(repo).list_refs()) == first


def test_a_signed_manifest_still_covers_what_it_covered(repo):
    from opentine._actions_manifest import build_body

    cli.main(["import", str(_claude(repo)), "--repo", "."])
    run = Repo.open(repo).load_run("heads/main")
    assert [e["verbs"] for e in build_body(run)["entries"]] == [["exec"], ["file.read"]]
    assert extract_actions(run)[0][0].verbs == ["exec", "git"]


def test_a_second_result_of_a_call_does_not_copy_its_arguments():
    run = Run(run_id="r", model_info="m")
    call = {"id": "t1", "name": "Bash", "input": {"command": "git push"}}
    run.add_step(StepKind.model, {}, outputs={"tool_calls": [call]})
    for number in range(2):
        run.add_step(StepKind.tool, {"name": "Bash", "tool_use_id": "t1", "n": number})
    actions, _, unread = extract_calls(run)
    assert [a.command for a in actions] == ["git push", ""] and unread == 0


@pytest.mark.parametrize(
    ("value", "name", "expected"),
    [
        ('{"command": "ls"}', "shell", {"command": "ls"}),
        ("", "shell", {}),
        ("ls -la", "shell", {"command": "ls -la"}),
        ("*** Begin Patch", "x", {"patch": "*** Begin Patch"}),
        ("*** Begin Patch", "shell", {"command": "*** Begin Patch"}),
        ("*** a", "apply_patch", {"patch": "*** a"}),
        ("*** a", "x", None),
        ("plain", "think", None),
        ("{broken", "shell", None),
        ('{"a":' * 5000, "shell", None),
        ([1], "shell", None),
        (None, "shell", None),
    ],
)
def test_arguments_are_read_as_a_mapping_or_not_at_all(value, name, expected):
    assert as_arguments(value, name) == expected


def test_text_sent_to_a_shell_tool_is_a_command_whatever_it_looks_like(repo, capsys):
    rows = [
        ("session_meta", {"id": "c1"}),
        ("response_item", {"type": "custom_tool_call", "call_id": "k1", "name": "exec_command",
                           "input": "*** ; git push"}),
        ("response_item", {"type": "custom_tool_call_output", "call_id": "k1", "output": "ok"}),
    ]  # fmt: skip
    lines = [json.dumps({"type": kind, "payload": payload}) for kind, payload in rows]
    (repo / "rollout-1.jsonl").write_text("\n".join(lines), encoding="utf-8")
    cli.main(["import", "rollout-1.jsonl", "--repo", "."])
    code, body = _audit(capsys)
    assert code == 1 and [v["rule"] for v in body["violations"]] == ["no-git"]


def test_a_call_with_no_recorded_result_is_counted(repo, capsys):
    path = _claude(repo)
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[:2]), encoding="utf-8")  # killed before any result
    cli.main(["import", str(path), "--repo", "."])
    code, body = _audit(capsys)
    assert (code, body["partial"], body["coverage"]["unreadable_calls"]) == (1, True, 2)
    assert _audit(capsys, "--allow-partial")[0] == 0


def _calls(*calls, results=()):
    run = Run(run_id="r", model_info="m")
    run.add_step(StepKind.model, {}, outputs={"tool_calls": list(calls)})
    for inputs in results:
        run.add_step(StepKind.tool, inputs)
    return extract_calls(run)[2]


def test_two_calls_under_one_id_are_not_answered_by_one_result():
    calls = [{"id": "t", "name": "Bash", "input": {"command": line}} for line in ("rm x", "ls")]
    result = {"name": "Bash", "tool_use_id": "t"}
    assert _calls(*calls, results=[result]) == 1
    assert _calls(calls[1], calls[1], results=[result]) == 0  # the same call, written twice


def test_a_step_without_a_call_id_answers_the_call_it_repeats():
    """A run of opentine's own agent loop: its tool steps hold a name and arguments only."""
    call = {"id": "t", "name": "sh", "arguments": {"command": "ls"}}
    same, other = ({"name": "sh", "arguments": {"command": line}} for line in ("ls", "pwd"))
    assert _calls(call, results=[same]) == 0
    assert _calls(call, results=[other]) == 1
    assert _calls(call, {**call, "id": "u"}, results=[same]) == 1
