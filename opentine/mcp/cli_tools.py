"""MCP tools generated from :data:`opentine.mcp.registry.CLI_TOOLS`.

Each tool builds the ``tine`` argv its registry entry names, runs it in process
with ``--json`` and returns the parsed payload -- the same bytes the command
prints, so the tool cannot drift from the CLI. Arguments come from a model
reading untrusted run content: each is type-checked and bounded, and a value
that looks like an option is refused, so it can only ever fill its own slot.
"""

from __future__ import annotations

import contextlib
import inspect
import io
import json
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from opentine._usage_error import UsageError
from opentine.commands.errors import error_payload
from opentine.mcp.confine import folder_argument, own_database, run_argument
from opentine.mcp.errors import Refused, ToolFailure
from opentine.mcp.registry import CLI_TOOLS, Param, ToolSpec
from opentine.mcp.stopping import acquire, stopped
from opentine.query.sql import Bounds, bounded

MAX_MCP_LIMIT = 1_000
#: The largest payload a generated tool returns, as JSON: a model has to read it.
MAX_MCP_RESULT_BYTES = 4 * 1024 * 1024
#: One CLI invocation at a time: it swaps ``sys.stdout`` and the runs directory.
_LOCK = threading.Lock()
#: What one ``query`` may take besides its steps: the lock is held meanwhile.
QUERY_BOUNDS = Bounds(seconds=5.0, max_length=100_000, stopped=stopped)


def _value(param: Param, value: Any) -> str | None:
    if value is None:
        if param.required:
            raise UsageError(f"{param.name} is required")
        return None
    if param.kind is int:
        if type(value) is not int or not 1 <= value <= MAX_MCP_LIMIT:
            raise UsageError(f"{param.name} must be an integer from 1 to {MAX_MCP_LIMIT}")
        return str(value)
    if not isinstance(value, str) or not 0 < len(value) <= param.max_chars:
        raise UsageError(f"{param.name} must be 1 to {param.max_chars} characters")
    if value.startswith("-") or "\0" in value:
        raise UsageError(f"{param.name} may not start with '-' or hold a NUL")
    if param.verb and value.strip() == param.verb:
        raise UsageError(f"{param.name} may not be the word {param.verb!r}")
    return value


def cli_argv(spec: ToolSpec, repo_path: str | Path, **arguments: Any) -> list[str]:
    """The ``tine`` argv a generated tool runs for *arguments*."""
    argv = list(spec.argv)
    for param in spec.params:
        text = _value(param, arguments.get(param.name, param.default))
        if text is not None:
            argv += [param.flag, text] if param.flag else [text]
    argv += list(spec.extra)
    if spec.repo:
        argv += ["--repo", str(repo_path)]
    return [*argv, "--json"]


def run_cli_json(argv: list[str], runs_dir: str | Path) -> Any:
    """Run ``tine ARGV`` in process; its JSON payload (a list for NDJSON output)."""
    from opentine import cli
    from opentine.commands import common

    out, err, code = io.StringIO(), io.StringIO(), 0
    acquire(_LOCK)
    try:
        shared = common.RUNS_DIR  # ``cli.main`` copies its own there
        saved, cli.RUNS_DIR = cli.RUNS_DIR, Path(runs_dir)
        try:
            with (contextlib.redirect_stdout(out), contextlib.redirect_stderr(err),
                  bounded(QUERY_BOUNDS)):  # fmt: skip
                cli.main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
        finally:
            cli.RUNS_DIR, common.RUNS_DIR = saved, shared
    finally:
        _LOCK.release()
    text = out.getvalue()
    if len(text) > MAX_MCP_RESULT_BYTES:
        raise Refused(f"the result is over {MAX_MCP_RESULT_BYTES} bytes; ask for less", "too-large")
    try:
        payload = json.loads(text)
    except ValueError:
        lines = [line for line in text.splitlines() if line.strip()]
        try:
            payload = [json.loads(line) for line in lines]
        except ValueError:
            payload = None
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        raise ToolFailure(payload)  # the command failed: its own error object
    if code and not isinstance(payload, dict):  # a verdict (exit 1 or 4) is still a result
        message = (err.getvalue() or text).strip().splitlines()
        why = message[-1] if message else f"tine {argv[0]} exited {code}"
        raise ToolFailure(error_payload(why, code))
    if payload is None or payload == []:
        raise ValueError(f"tine {argv[0]} printed no JSON")
    return payload


def _confined(param: Param, value: str, repo_path: str | Path, runs_dir: str | Path) -> str:
    if param.confine == "folder":
        return folder_argument(value, repo_path)
    return run_argument(value, repo_path, runs_dir)


def _check_index(repo_path: str | Path, built: bool) -> None:
    from opentine.query.index import index_path
    from opentine.repo import Repo

    store = Path(Repo.open(repo_path).path)
    if not own_database(store, lambda: index_path(store)).is_file() and built:
        raise Refused("no query index: run `tine query index --rebuild`", "no-query-index")


def _saved_run(value: str, runs_dir: str | Path, required: bool) -> str:
    """*value*, or the full path of the saved run it is the stored id or path of.

    The command looks a run up by file name; ``list_runs`` gives its stored id. Only a
    full path names the file found here: the command reads a bare name as a path in the
    current folder first, and that one was not checked.
    """
    from opentine.mcp_server import find_run

    if Path(value).is_file():
        return value
    try:
        found = find_run(value, runs_dir)
    except FileNotFoundError:
        if required:
            raise  # "Run not found", as the other tools say it
        return value
    named = found.parent == Path(runs_dir).resolve() and found.stem.startswith(value)
    return value if named else str(found)


def _tool(spec: ToolSpec, runs_dir: str | Path, repo_path: str | Path) -> Callable[..., Any]:
    def tool(**arguments: Any) -> Any:
        for param in spec.params:
            if param.confine and _value(param, arguments.get(param.name)) is not None:
                arguments[param.name] = _confined(param, arguments[param.name], repo_path, runs_dir)
        if spec.indexed:
            _check_index(repo_path, spec.built)
        if "run_id" in arguments:
            value = _value(spec.params[0], arguments["run_id"]) or ""
            arguments["run_id"] = _saved_run(value, runs_dir, spec.saved)
        return run_cli_json(cli_argv(spec, repo_path, **arguments), runs_dir)

    parameters = [
        inspect.Parameter(
            param.name,
            inspect.Parameter.KEYWORD_ONLY,
            default=inspect.Parameter.empty if param.required else param.default,
            annotation=param.kind if param.required else param.kind | None,
        )
        for param in spec.params
    ]
    tool.__name__ = tool.__qualname__ = spec.name
    tool.__doc__ = spec.doc
    tool.__signature__ = inspect.Signature(parameters, return_annotation=Any)  # type: ignore[attr-defined]
    tool.__annotations__ = {p.name: p.annotation for p in parameters} | {"return": Any}
    return tool


def register_cli_tools(mcp: Any, runs_dir: str | Path, repo_path: str | Path) -> None:
    """Register every generated tool; the server's proxy decides which are exposed."""
    from opentine.mcp.safety import safe_errors

    mcp = safe_errors(mcp)
    for spec in CLI_TOOLS:
        mcp.tool()(_tool(spec, runs_dir, repo_path))


__all__ = ["cli_argv", "register_cli_tools", "run_cli_json"]
