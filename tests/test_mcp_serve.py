"""``tine mcp serve`` over real pipes: protocol, schemas, coded errors and the trust model."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from opentine import cli
from opentine.core import Run, StepKind
from opentine.mcp.registry import TOOLS, exposed
from opentine.repository import Repo
from opentine.trace import Recorder, TraceEvent

pytest.importorskip("mcp.server.mcpserver")  # SDK 1.x has the handshake only
jsonschema = pytest.importorskip("jsonschema")

ROOT = Path(__file__).resolve().parents[1]
HELLO = {"protocolVersion": "2025-11-25", "capabilities": {},
         "clientInfo": {"name": "t", "version": "1"}}  # fmt: skip
META = "io.modelcontextprotocol/"


class Client:
    """One server process; ``ask`` blocks on the answer (a watchdog only stops a hang)."""

    def __init__(self, repo: Path, *flags: str, cwd: Path, **env: str) -> None:
        held = {k: v for k, v in os.environ.items() if not k.startswith("OPENTINE_MCP")}
        argv = [sys.executable, "-m", "opentine.cli", "mcp", "serve", "--repo", str(repo), *flags]
        self.log = open(cwd / "stderr.log", "wb")
        self.process = subprocess.Popen(argv, cwd=cwd, env={**held, "PYTHONPATH": str(ROOT), **env},
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=self.log)  # fmt: skip
        self.watchdog = threading.Timer(180, self.process.kill)
        self.watchdog.daemon = True
        self.watchdog.start()
        self.lines: list[bytes] = []
        self.count = 0

    def raw(self, text: str) -> None:
        self.process.stdin.write(text.encode() + b"\n")
        self.process.stdin.flush()

    def read(self) -> dict:
        line = self.process.stdout.readline()
        assert line, "the server closed stdout"
        self.lines.append(line)
        return json.loads(line)

    def ask(self, method: str, params: dict | None = None) -> dict:
        self.count += 1
        self.raw(json.dumps({"jsonrpc": "2.0", "id": self.count, "method": method,
                             "params": params or {}}))  # fmt: skip
        while (answer := self.read()).get("id") != self.count:
            pass
        return answer

    def hello(self) -> Client:
        assert self.ask("initialize", HELLO)["result"]["protocolVersion"] == "2025-11-25"
        self.raw('{"jsonrpc": "2.0", "method": "notifications/initialized"}')
        return self

    def tools(self) -> dict[str, dict]:
        return {tool["name"]: tool for tool in self.ask("tools/list")["result"]["tools"]}

    def call(self, name: str, **arguments) -> dict:
        return self.ask("tools/call", {"name": name, "arguments": arguments})["result"]

    def error(self, name: str, **arguments) -> dict:
        result = self.call(name, **arguments)
        assert result["isError"] is True and "structuredContent" not in result
        return json.loads(result["content"][0]["text"])["error"]

    def close(self) -> tuple[int, bytes]:
        """End of input; the exit status and whatever was still on stdout."""
        rest, _ = self.process.communicate()
        self.watchdog.cancel()
        self.log.close()
        return self.process.returncode, rest


def _tine(*argv: str) -> None:
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        assert exc.code in (0, None), argv


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    base = tmp_path_factory.mktemp("serve")
    root, outside = base / "repo", base / "outside"
    (root / ".tine_runs").mkdir(parents=True)
    outside.mkdir()
    for where, name in ((root / ".tine_runs", "legacy_run"), (outside, "secret_run")):
        run = Run(id=name, model_info="mock-model", user_prompt="prompt")
        step = run.add_step(StepKind.model, {"text": "ask"}, {"text": "answer"}, usage={"input": 3})
        run.add_step(StepKind.done, {"text": "done"}, parent_id=step.id)
        run.save(where / f"{name}.tine")
    repo = Repo.init(root)
    recorder = Recorder.start(repo, capture=False)
    recorder.append(TraceEvent("model", 1, "trace", "span", outputs={"text": "ok"}))
    oid = recorder.finalize()
    repo.update_ref("heads/main", oid)
    here = Path.cwd()
    os.chdir(base)
    try:
        _tine("keygen", "--unencrypted", "--output", "k")
        (base / "d.jsonl").write_text(
            '{"id":"a","input":"x","expected":"1"}\n{"id":"b","input":"y","expected":"2"}\n'
        )
        for name, last in (("one", "2"), ("two", "3")):
            lines = [{"id": "a", "output": "1"}, {"id": "b", "output": last}]
            (base / "o.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
            for folder in (root / "evals" / name, outside / name):
                _tine("eval", "run", "d.jsonl", "--scorer", "exact", "--key-file", "k", "--run",
                      oid, "--outputs", "o.jsonl", "--output", str(folder))  # fmt: skip
        _tine("repo", "search", "x", "--rebuild-index", "--repo", str(root))
    finally:
        os.chdir(here)
    event = repo.get(oid).payload()["tips"][0]
    return SimpleNamespace(base=base, root=root, outside=outside, repo=repo, oid=oid, event=event)


@pytest.fixture(scope="module")
def client(world, tmp_path_factory):
    served = Client(world.root, cwd=tmp_path_factory.mktemp("cwd")).hello()
    yield served
    code, rest = served.close()
    assert (code, rest) == (0, b"")


@pytest.fixture(scope="module")
def writer(world, tmp_path_factory):
    where = tmp_path_factory.mktemp("cwd")
    served = Client(world.root, "--allow-writes", cwd=where, OPENTINE_MCP_IDENTITY="ops").hello()
    yield served
    assert served.close() == (0, b"")


def _state(root: Path) -> dict[str, bytes]:
    """Everything recorded: objects, refs, runs and evals (not the derived indexes)."""
    kept = ("objects", "refs", "packs", "logs", "op-log", "HEAD", "config.json")
    files = [p for name in kept for p in (root / ".tine" / name).rglob("*") if p.is_file()]
    files += [*(root / ".tine_runs").glob("*.tine"), *(root / "evals").rglob("*.json*")]
    return {str(p): p.read_bytes() for p in files}


def _arguments(world) -> dict[str, dict]:
    run, legacy = {"run_id": world.oid}, {"run_id": "legacy_run"}
    return {
        "list_runs": {}, "show_run": legacy, "cost": legacy, "verify_run": legacy,
        "diff_runs": {"run_a": "legacy_run", "run_b": "legacy_run"}, "find_actions": {},
        "log": {}, "fleet_status": {}, "fanout_status": {}, "stats": {}, "code_graph": {},
        "agent_show": {"target": world.oid}, "search_runs": {}, "recall": {"query": "ok"},
        "inspect_object": {"object_id": world.oid}, "context_slice": {"event_id": world.event},
        "semantic_diff": {"run_a": run["run_id"], "run_b": run["run_id"]},
        "eval_verify": {"eval_dir": "evals/one"},
        "eval_compare": {"a": "evals/one", "b": "evals/two", "method": "permutation"},
        "query": {"sql": "SELECT oid, status FROM runs"}, "query_index": {},
        "budget_status": {"subject": "loop:x"}, "budget_ledger": {"subject": "loop:x"},
        "budget_check": {"subject": "agent:x"},
    }  # fmt: skip


def test_the_default_lists_only_read_tools_each_with_an_output_schema(client):
    tools = client.tools()
    assert set(tools) == exposed(allow_writes=False)
    assert {"eval_verify", "eval_compare", "query", "query_index", "budget_status",
            "budget_ledger", "budget_check"} <= set(tools)  # fmt: skip
    for name, tool in tools.items():
        schema = tool["outputSchema"]
        jsonschema.Draft202012Validator.check_schema(schema)
        assert schema["type"] == "object", name  # MCP 2025-11-25 takes no other root
        assert '"$ref"' not in json.dumps(schema), name
        assert tool["annotations"]["readOnlyHint"] is True, name


def test_every_read_tool_answers_what_its_schema_says_and_changes_nothing(world, client):
    calls = _arguments(world)
    tools = client.tools()
    assert set(calls) == set(tools)
    _tine("query", "index", "--rebuild", "--repo", str(world.root))
    before = _state(world.root)
    for name, arguments in calls.items():
        result = client.call(name, **arguments)
        assert result["isError"] is False, (name, result)
        jsonschema.validate(result["structuredContent"], tools[name]["outputSchema"])
        assert result["content"][0]["type"] == "text" or result["structuredContent"] == {
            "result": []
        }
    assert before and _state(world.root) == before


def test_query_does_not_build_an_index_and_cannot_write(world, tmp_path):
    root = tmp_path / "bare"
    Repo.init(root)
    served = Client(root, cwd=tmp_path).hello()
    error = served.error("query", sql="SELECT 1 AS x")
    assert (error["code"], error["reason"]) == ("refused", "no-query-index")
    assert not (root / ".tine" / "query").exists()
    assert served.call("query_index")["structuredContent"]["exists"] is False
    _tine("query", "index", "--rebuild", "--repo", str(root))
    assert served.call("query", sql="SELECT 1 AS x")["structuredContent"]["rows"] == [{"x": 1}]
    for sql in ("DELETE FROM runs", "ATTACH 'x.db' AS y", "PRAGMA user_version = 1"):
        assert "query.refused" in served.error("query", sql=sql)["message"]
    assert not (root / "x.db").exists()
    assert served.close()[0] == 0


@pytest.mark.parametrize(
    ("name", "arguments", "code", "reason"),
    [
        ("cost", {"run_id": "nope"}, "not_found", "run"),
        ("show_run", {"run_id": "nope"}, "not_found", "run"),
        ("log", {"ref": "heads/nope"}, "not_found", "ref"),
        ("cost", {}, "usage", None),
        ("cost", {"run_id": "--help"}, "usage", None),
        ("log", {"limit": 0}, "usage", None),
        ("find_actions", {"source": "elsewhere"}, "usage", None),
        ("eval_compare", {"a": "evals/one", "b": "evals/one", "method": "vibes"}, "usage", None),
        ("query", {"sql": "SELECT"}, "error", None),
    ],
)
def test_a_failed_call_carries_the_cli_error_code(world, client, name, arguments, code, reason):
    _tine("query", "index", "--rebuild", "--repo", str(world.root))
    error = client.error(name, **arguments)
    assert (error["code"], error.get("reason")) == (code, reason), error
    assert cli_exit(code) == error["exit_code"]


def cli_exit(code: str) -> int:
    from opentine.commands.errors import CODES

    return {name: number for number, name in CODES.items()}.get(code, 1)


def test_the_error_object_is_the_one_the_cli_prints(world, client, capsys):
    error = client.error("budget_status", subject="nobody")
    with pytest.raises(SystemExit):
        cli.main(["budget", "status", "nobody", "--repo", str(world.root), "--json"])
    assert error == json.loads(capsys.readouterr().out)["error"]


def test_refused_arguments_name_the_field_and_not_its_value(client):
    error = client.error("log", limit="sk-hidden-value")
    assert error["code"] == "usage" and "limit" in error["message"]
    assert "sk-hidden-value" not in json.dumps(error)


def test_nothing_outside_the_repository_is_read(world, client):
    run = world.outside / "secret_run.tine"
    folder = world.outside / "one"
    calls = [
        *((n, {"run_id": p}) for n in ("cost", "verify_run") for p in (str(run), f"../{run.name}")),
        ("agent_show", {"target": str(run)}),
        ("eval_verify", {"eval_dir": str(folder)}),
        ("eval_verify", {"eval_dir": "../outside/one"}),
        ("eval_compare", {"a": "evals/one", "b": str(folder)}),
        # The same refusal when there is nothing there: no test for what exists.
        ("cost", {"run_id": str(world.outside / "absent.tine")}),
    ]
    for name, arguments in calls:
        error = client.error(name, **arguments)
        assert (error["code"], error["reason"]) == ("refused", "outside-repository"), name
        assert "secret_run" not in error["message"]
    assert client.error("show_run", run_id=str(run))["code"] == "not_found"


def test_a_link_out_of_the_repository_is_not_followed(world, client):
    (world.root / "links").mkdir()
    try:
        (world.root / "links" / "run.tine").symlink_to(world.outside / "secret_run.tine")
        (world.root / "links" / "folder").symlink_to(world.outside / "one", True)
        inner = world.root / "links" / "inner"
        inner.mkdir()
        for path in (world.outside / "one").iterdir():
            (inner / path.name).symlink_to(path)
    except OSError:
        pytest.skip("this account may not create symlinks")
    for name, arguments in (
        ("cost", {"run_id": "links/run.tine"}),
        ("eval_verify", {"eval_dir": "links/folder"}),
        ("eval_verify", {"eval_dir": "links/inner"}),
    ):
        assert client.error(name, **arguments)["reason"] == "outside-repository"


def test_writes_need_the_flag_and_not_an_environment_variable(world, tmp_path):
    served = Client(world.root, cwd=tmp_path, OPENTINE_MCP_ALLOW_WRITES="1").hello()
    assert set(served.tools()) == exposed(allow_writes=False)
    answer = served.ask("tools/call", {"name": "attest_run", "arguments": {}})
    assert answer["error"]["code"] == -32602
    assert served.close()[0] == 0


def test_the_flag_adds_exactly_the_write_tools(world, writer):
    tools = writer.tools()
    added = set(tools) - exposed(allow_writes=False)
    assert added == {"fork_run", "fork_run_v3", "resume_run_v3", "evaluate_run", "attest_run"}
    assert all(tools[name]["annotations"]["readOnlyHint"] is False for name in added)
    calls = {
        "fork_run": {"run_id": "legacy_run", "from_step": 0},
        "fork_run_v3": {"run_id": world.oid, "from_event": world.event, "ref": "experiments/a"},
        "resume_run_v3": {"run_id": world.oid, "ref": "experiments/b"},
        "evaluate_run": {"run_id": world.oid, "scores": {"q": 1.0}, "evaluator": "boss"},
        "attest_run": {"run_id": world.oid, "claim": {"kind": "note"}, "signer": "boss"},
    }
    for name, arguments in calls.items():
        result = writer.call(name, **arguments)
        assert result["isError"] is False, (name, result)
        jsonschema.validate(result["structuredContent"], tools[name]["outputSchema"])
        if made := result["structuredContent"].get("attestation_id"):
            assert Repo.open(world.root).get(made).payload()["signer"] == "ops"


def test_no_tool_promotes_approves_or_moves_an_existing_ref(world, writer):
    names = set(writer.tools())
    assert not [n for n in names if any(w in n for w in ("promote", "purge", "gc", "delete"))]
    assert TOOLS["promote_run"].operator_only
    asked = {"name": "promote_run", "arguments": {"run_id": world.oid, "name": "prod"}}
    assert writer.ask("tools/call", asked)["error"]["code"] == -32602
    for claim in ({"kind": "approval"}, {"kind": "note", "convention": "x.promotion/1"}):
        error = writer.error("attest_run", run_id=world.oid, claim=claim)
        assert (error["code"], error["reason"]) == ("refused", "mcp.claim-refused")
    fork = {"run_id": world.oid, "from_event": world.event}
    for ref in ("heads/main", "promotions/prod", "tags/v1", "refs/heads/main"):
        for call in (("fork_run_v3", fork), ("resume_run_v3", {"run_id": world.oid})):
            error = writer.error(call[0], **call[1], ref=ref)
            assert (error["code"], error["reason"]) == ("refused", "protected-ref"), ref
    writer.call("fork_run_v3", **fork, ref="experiments/taken")
    held = Repo.open(world.root).read_ref("experiments/taken")
    assert writer.error("fork_run_v3", **fork, ref="experiments/taken")["reason"] == "ref-exists"
    repo = Repo.open(world.root)
    assert repo.read_ref("experiments/taken") == held
    assert repo.read_ref("heads/main") == world.oid


def test_a_malformed_line_is_answered_and_the_connection_goes_on(world, tmp_path):
    served = Client(world.root, cwd=tmp_path).hello()
    for line, code, held in (
        ("{not json", -32700, None),
        ("[]", -32600, None),
        ('{"jsonrpc": "2.0", "id": 77}', -32600, 77),
        ('{"jsonrpc": "2.0", "id": "x", "method": 5}', -32600, "x"),
    ):
        served.raw(line)
        answer = served.read()
        assert (answer["error"]["code"], answer["id"]) == (code, held), line
    served.raw("")  # a blank line is not a message
    assert served.ask("ping")["result"] == {}
    assert served.ask("tools/nope")["error"]["code"] == -32601
    assert served.close() == (0, b"")
    assert all(json.loads(line)["jsonrpc"] == "2.0" for line in served.lines)


def test_end_of_input_is_a_clean_exit_with_nothing_on_stdout(world, tmp_path):
    assert Client(world.root, cwd=tmp_path).close() == (0, b"")


def test_the_current_protocol_is_negotiated_per_request(world, tmp_path):
    served = Client(world.root, cwd=tmp_path)

    def meta(version: str) -> dict:
        return {"_meta": {META + "protocolVersion": version, META + "clientCapabilities": {},
                          META + "clientInfo": HELLO["clientInfo"]}}  # fmt: skip

    found = served.ask("server/discover", meta("2026-07-28"))["result"]
    assert "2026-07-28" in found["supportedVersions"]
    listed = served.ask("tools/list", meta("2026-07-28"))["result"]
    assert {tool["name"] for tool in listed["tools"]} == exposed(allow_writes=False)
    refused = served.ask("tools/list", meta("1900-01-01"))["error"]
    assert refused["code"] == -32022 and "2026-07-28" in refused["data"]["supported"]
    assert served.close()[0] == 0


def test_a_handshake_for_a_newer_version_is_refused_not_downgraded(world, tmp_path):
    served = Client(world.root, cwd=tmp_path)
    error = served.ask("initialize", {**HELLO, "protocolVersion": "2099-01-01"})["error"]
    assert error["code"] == -32022 and "2025-11-25" in error["data"]["supported"]
    served.close()


def test_without_a_repository_it_says_so_on_stderr_and_exits(tmp_path):
    served = Client(tmp_path, cwd=tmp_path)
    assert served.close() == (1, b"")
    assert b"mcp serve: no .tine repository" in (tmp_path / "stderr.log").read_bytes()


def test_a_saved_run_is_read_by_the_id_list_runs_gives(client, world):
    """Its file may have any name (``tine import --save NAME.tine``)."""
    saved = world.root / ".tine_runs" / "session.tine"
    world.repo.load_run(world.oid).save(saved)
    nested = saved.parent / "sub" / "deep.tine"
    nested.parent.mkdir()
    nested.write_bytes(saved.read_bytes())
    try:
        for name in (world.oid, "session.tine", "session", "sub/deep.tine"):
            assert client.call("show_run", run_id=name)["isError"] is False
            assert client.call("verify_run", run_id=name)["isError"] is False
            assert client.call("cost", run_id=name)["isError"] is False
    finally:
        saved.unlink()
        nested.unlink()
        nested.parent.rmdir()
