"""``tine mcp serve`` against a repository and a client that mean harm."""

from __future__ import annotations

import json
import ntpath
import posixpath
import shutil
import sqlite3
import subprocess
import threading
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

from opentine import _code_graph, cli
from opentine.core import Run, StepKind
from opentine.mcp import cli_tools, confine, identity, stopping
from opentine.mcp.errors import Refused, ToolFailure
from opentine.mcp.registry import TOOLS
from opentine.query import sql as query_sql
from opentine.repository import Repo
from opentine.trace import Recorder, TraceEvent

pytest.importorskip("mcp.server.mcpserver")
from tests.test_mcp_serve import Client, _tine  # noqa: E402

#: One step of it builds a megabyte: hours of work within the step count.
SLOW = (
    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c LIMIT 100000000) "
    "SELECT sum(length(replace(hex(randomblob(40000)),'0','1'))) AS n FROM c"
)


def _link(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target.is_dir())
    except OSError:
        pytest.skip("this account may not create symlinks")


def _save(folder: Path, name: str) -> Path:
    folder.mkdir(exist_ok=True)
    run = Run(id=name, model_info="mock-model", user_prompt="prompt")
    run.add_step(StepKind.model, {"text": "ask"}, {"text": "answer"})
    run.save(folder / f"{name}.tine")
    return folder / f"{name}.tine"


@pytest.fixture
def room(tmp_path, monkeypatch):
    root, outside = tmp_path / "repo", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    repo = Repo.init(root)
    recorder = Recorder.start(repo, capture=False)
    recorder.append(TraceEvent("model", 1, "trace", "span", outputs={"text": "ok"}))
    oid = recorder.finalize()
    repo.update_ref("heads/main", oid)
    monkeypatch.chdir(root)
    return SimpleNamespace(root=root, outside=outside, repo=repo, oid=oid)


def _call(room, tool: str, **arguments):
    return cli_tools._tool(TOOLS[tool], ".tine_runs", ".")(**arguments)


# -- paths ------------------------------------------------------------------------------


@pytest.mark.parametrize("linked", ["index.sqlite", "query", "index.sqlite-wal"])
def test_query_reads_only_the_repositorys_own_index(room, linked):
    held = room.outside / "query"
    held.mkdir()
    with closing(sqlite3.connect(held / "index.sqlite")) as db:
        db.execute("CREATE TABLE meta (key TEXT, value TEXT)")
        db.execute("CREATE TABLE urls (url TEXT)")
        db.execute("INSERT INTO urls VALUES ('SECRET')")
        db.commit()
    (held / "index.sqlite-wal").write_bytes(b"")
    query = room.root / ".tine" / "query"
    if linked == "query":
        _link(query, held)
    else:
        query.mkdir()
        if linked != "index.sqlite":
            shutil.copy(held / "index.sqlite", query)
        _link(query / linked, held / linked)
    for tool, arguments in (("query", {"sql": "SELECT * FROM urls"}), ("query_index", {})):
        with pytest.raises(Refused) as refused:
            _call(room, tool, **arguments)
        assert refused.value.reason == "outside-repository"


def test_recall_and_search_read_only_the_repositorys_own_index(room, tmp_path):
    _tine("repo", "search", "x", "--rebuild-index")
    index = room.root / ".tine" / "index"
    served = Client(room.root, cwd=tmp_path).hello()
    assert served.call("recall", query="ok")["structuredContent"]["indexed"] is True
    shutil.move(index, room.outside / "index")
    _link(index, room.outside / "index")
    for tool in ("recall", "search_runs"):
        assert served.error(tool, query="ok")["reason"] == "outside-repository"
    assert served.close()[0] == 0


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_the_code_graph_does_not_follow_a_folder_that_became_a_link(tmp_path):
    root, outside = tmp_path / "repo", tmp_path / "outside"
    (root / "pkg").mkdir(parents=True)
    outside.mkdir()
    for path in (root / "pkg" / "a.py", root / "b.py"):
        path.write_text("def mine(): pass\n", encoding="utf-8")
    (outside / "a.py").write_text("def private_function(): pass\n", encoding="utf-8")
    for argv in (["init", "-q"], ["add", "."]):
        subprocess.run(["git", *argv], cwd=root, check=True, capture_output=True)
    assert len(_code_graph.build(root)["files"]) == 2
    shutil.rmtree(root / "pkg")
    _link(root / "pkg", outside)
    graph = _code_graph.build(root)
    assert [row["path"] for row in graph["files"]] == ["b.py"]
    assert "private_function" not in json.dumps(graph)


def test_a_runs_folder_that_links_out_is_refused(room, tmp_path):
    secret = _save(room.outside, "secret_run")
    served = Client(room.root, cwd=tmp_path).hello()
    assert served.call("list_runs")["isError"] is False
    _link(room.root / ".tine_runs", room.outside)
    for tool, arguments in (("show_run", {"run_id": "secret_run"}), ("list_runs", {}),
                            ("cost", {"run_id": str(secret)})):  # fmt: skip
        error = served.error(tool, **arguments)
        assert (error["code"], error["reason"]) == ("refused", "outside-repository"), tool
    answer = served.ask("resources/read", {"uri": "run://secret_run"})
    assert "error" in answer and "mock-model" not in json.dumps(answer)
    assert served.close()[0] == 0


def test_a_path_outside_is_refused_before_the_file_system_sees_it(room, monkeypatch):
    touched = []
    for name in ("exists", "resolve", "stat", "is_file"):
        real = getattr(Path, name)

        def spy(self, *args, _real=real, **kwargs):
            touched.append(str(self))
            return _real(self, *args, **kwargs)

        monkeypatch.setattr(Path, name, spy)
    for value in ("/net/host/share/x.tine", "//host/share/x.tine", "\\\\host\\share\\x.tine",
                  "../elsewhere/x.tine"):  # fmt: skip
        with pytest.raises(Refused):
            confine.run_argument(value, ".", ".tine_runs")
        with pytest.raises(Refused):
            confine.folder_argument(value, ".")
        if "\\" not in value:  # a file name here; Windows is below
            assert confine.confined_run(room.root, room.root / value) is None
    assert not [path for path in touched if "share" in path or "elsewhere" in path]


@pytest.mark.parametrize(
    ("value", "inside"),
    [
        ("evals\\one", True), ("C:\\Repo\\x.tine", True), ("c:/repo/sub/../x.tine", True),
        ("..\\x.tine", False), ("C:\\repository\\x.tine", False), ("\\x.tine", False),
        ("\\\\host\\share\\x.tine", False), ("//host/share/x.tine", False),
        ("\\\\?\\C:\\repo\\x.tine", False), ("\\/host/share/x", False), ("D:x.tine", False),
    ],
)  # fmt: skip
def test_what_counts_as_inside_on_windows(value, inside):
    assert confine.written_inside(value, ("C:\\repo",), "C:\\repo", ntpath) is inside


def test_what_counts_as_inside_elsewhere():
    for value, inside in (("a/x.tine", True), ("/repo/x", True), ("/repository/x", False),
                          ("a/../../x", False), ("/", False)):  # fmt: skip
        assert confine.written_inside(value, ("/repo",), "/repo", posixpath) is inside, value


# -- work -------------------------------------------------------------------------------


def test_a_query_ends_at_its_time_limit(room, monkeypatch):
    _tine("query", "index", "--rebuild")
    limit = cli_tools.QUERY_BOUNDS.seconds
    bounds = query_sql.Bounds(seconds=0.0, max_length=100_000)
    monkeypatch.setattr(cli_tools, "QUERY_BOUNDS", bounds)
    with pytest.raises(ToolFailure, match="query.too-long"):
        _call(room, "query", sql=SLOW)
    assert 0 < limit <= 10


def test_a_query_may_not_build_a_large_value(room):
    _tine("query", "index", "--rebuild")
    with pytest.raises(ToolFailure, match="query.too-large"):
        _call(room, "query", sql="SELECT length(randomblob(200000)) AS n")
    assert cli.main(["query", "SELECT length(randomblob(200000)) AS n"]) is None  # the CLI may


def test_a_cancelled_query_stops_and_the_next_call_is_answered(room, monkeypatch):
    """With no time limit to help: only the cancellation can end it."""
    _tine("query", "index", "--rebuild")
    monkeypatch.setattr(
        cli_tools, "QUERY_BOUNDS",
        query_sql.Bounds(seconds=1e9, max_length=100_000, stopped=stopping.stopped),
    )  # fmt: skip
    import anyio

    async def scenario() -> list[str]:
        ended = threading.Event()

        def work() -> None:
            with pytest.raises(ToolFailure):
                _call(room, "query", sql=SLOW)
            ended.set()

        async def cancelled() -> None:
            await stopping.stoppable(lambda: anyio.to_thread.run_sync(work))

        async with anyio.create_task_group() as group:
            group.start_soon(cancelled)
            while not cli_tools._LOCK.locked():
                await anyio.sleep(0)
            group.cancel_scope.cancel()
        assert ended.is_set() and not cli_tools._LOCK.locked()
        return [_call(room, "query", sql="SELECT 1 AS x")["rows"][0]["x"]]

    assert anyio.run(scenario) == [1]


def test_a_call_cancelled_while_it_waits_never_runs(room):
    event = threading.Event()
    event.set()
    token = stopping._EVENT.set(event)
    try:
        with cli_tools._LOCK, pytest.raises(stopping.Stopped):
            stopping.acquire(cli_tools._LOCK)
        with pytest.raises(stopping.Stopped):
            stopping.acquire(cli_tools._LOCK)
        assert not cli_tools._LOCK.locked()
    finally:
        stopping._EVENT.reset(token)


def test_a_call_in_flight_when_the_input_ends_is_answered(room, tmp_path):
    served = Client(room.root, "--allow-writes", cwd=tmp_path).hello()
    for number in range(100, 104):
        params = {"name": "attest_run", "arguments": {"run_id": room.oid, "claim": {"n": number}}}
        served.raw(json.dumps({"jsonrpc": "2.0", "id": number, "method": "tools/call",
                               "params": params}))  # fmt: skip
    code, rest = served.close()
    answers = {row["id"]: row["result"]["isError"] for row in map(json.loads, rest.splitlines())}
    assert code == 0 and answers == dict.fromkeys(range(100, 104), False)
    assert len(list(room.repo.attestations_for(room.oid))) == 4


# -- protocol and answers ----------------------------------------------------------------


@pytest.mark.parametrize("held", ["null", "1.0", "1.5", "true", "{}", "[1]"])
def test_a_request_without_a_usable_id_is_answered(room, tmp_path, held):
    served = Client(room.root, cwd=tmp_path).hello()
    served.raw(f'{{"jsonrpc": "2.0", "id": {held}, "method": "tools/call", "params": '
               '{"name": "list_runs", "arguments": {}}}')  # fmt: skip
    answer = served.read()
    assert (answer["error"]["code"], answer["id"]) == (-32600, None)
    assert served.ask("ping")["result"] == {}
    assert served.close() == (0, b"")


def test_a_lone_surrogate_keeps_the_requests_id(room, tmp_path):
    served = Client(room.root, cwd=tmp_path).hello()
    for held, shown in (("7", 7), ('"a"', "a"), ('"\\ud800"', None)):
        served.raw(f'{{"jsonrpc": "2.0", "id": {held}, "method": "ping", "params": '
                   '{"x": "\\ud800"}}')  # fmt: skip
        answer = served.read()
        assert answer["id"] == shown and answer["error"]["code"] in (-32600, -32700)
    assert served.ask("ping")["result"] == {}
    assert served.close() == (0, b"")


def test_the_word_index_is_not_a_statement(room):
    _tine("query", "index", "--rebuild")
    for word in ("index", " index\n"):
        with pytest.raises(ValueError, match="may not be the word 'index'"):
            _call(room, "query", sql=word)


def test_a_missing_run_is_an_error_for_verify_run_and_for_an_empty_id(room, tmp_path):
    _save(room.root / ".tine_runs", "only_run")
    served = Client(room.root, cwd=tmp_path).hello()
    assert served.call("verify_run", run_id="only")["isError"] is False
    for missing in ("nope", "heads/main", room.oid):
        error = served.error("verify_run", run_id=missing)
        assert (error["code"], error["reason"]) == ("not_found", "run"), missing
    assert served.error("show_run", run_id="")["code"] == "not_found"
    assert served.close()[0] == 0


def test_no_read_tool_makes_a_runs_folder(room, tmp_path):
    served = Client(room.root, cwd=tmp_path).hello()
    for tool, arguments in (("cost", {"run_id": "q"}), ("verify_run", {"run_id": "q"}),
                            ("stats", {}), ("find_actions", {}), ("agent_show", {"target": "q"}),
                            ("fleet_status", {}), ("fanout_status", {}),
                            ("list_runs", {})):  # fmt: skip
        served.call(tool, **arguments)
        assert not (room.root / ".tine_runs").exists(), tool
    assert served.close()[0] == 0


@pytest.mark.parametrize(
    "line", ["[]", "null", "{}", '{"item": "a", "passed": true, "score": "x"}']
)
def test_a_malformed_eval_names_its_line(room, line):
    for name in ("a", "b"):
        (room.root / name).mkdir()
        (room.root / name / "verdicts.jsonl").write_text(line + "\n", encoding="utf-8")
    with pytest.raises(ToolFailure, match="a: verdict 1 is malformed"):
        _call(room, "eval_compare", a="a", b="b")


def test_a_lone_surrogate_in_an_answer_is_replaced(room, tmp_path):
    (room.root / "ev").mkdir()
    (room.root / "ev" / "verdicts.jsonl").write_text('{"item": "\\ud800"}\n', encoding="utf-8")
    served = Client(room.root, cwd=tmp_path).hello()
    result = served.call("eval_verify", eval_dir="ev")
    assert result["structuredContent"]["failures"][0]["item"] == "\ufffd"
    assert served.close()[0] == 0


# -- claims -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "claim",
    [
        {"kind\u200b": "approval", "note": "LGTM"},
        {"kind": "note", "\u200bkind": "approval"},
        {"kind": "note", "more": [{"a": {"kind\u200b": "approval"}}]},
        {"Kind": "approval"},
        {"kind ": "approval"},
        {"\uff4bind": "approval"},
        {"\u043aind": "approval"},
        {"kind": ["approval"]},
        {"convention": {"x": 1}},
        {"type": "approval"},
    ],
)
def test_a_gate_claim_is_refused_however_its_key_is_spelled(claim):
    with pytest.raises(Refused) as refused:
        identity.refuse_gate_claims(claim)
    assert refused.value.reason == identity.CLAIM_REFUSED


def test_an_ordinary_claim_is_still_written():
    identity.refuse_gate_claims({"kind": "note", "Text": "Gr\u00f6\u00dfe", "deep": {"\u00e9": 1}})


@pytest.mark.parametrize("tool", ["cost", "verify_run"])
def test_a_stored_id_reads_the_saved_run_and_nothing_of_that_name_here(room, tool):
    runs = room.root / ".tine_runs"
    for name in ("docs", "evil"):
        _save(runs, f"stored-{name}").replace(runs / f"{name}.tine")
    before = {name: _call(room, tool, run_id=f"stored-{name}") for name in ("docs", "evil")}
    (room.root / "docs").mkdir()
    assert _call(room, tool, run_id="stored-docs") == before["docs"]
    _link(room.root / "evil", _save(room.outside, "private-run"))
    assert _call(room, tool, run_id="stored-evil") == before["evil"]
    with pytest.raises(Refused):
        _call(room, tool, run_id="evil")
