"""``tine record -- CMD [ARGS...]``: record every model call a program makes.

A localhost proxy (:mod:`opentine._record_proxy`) stands in for each provider's
base URL in the child's environment. Calls are forwarded to the real upstream and
streamed back unchanged; each one becomes a ``model`` step of a run saved like
every other ``tine run`` (same ``.tine_runs`` default, ``--save``/``--force``,
receipt and tree). The exit code is the child's own.
"""

from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path
from typing import Any

from opentine._assurance import proxy_marker, witness_save
from opentine._assurance_cli import add_proxy_parser, cmd_proxy
from opentine._v4_values import mark_lenient
from opentine.commands.common import _terminal, console
from opentine.commands.errors import USAGE, fail, note
from opentine.commands.flags import _require_output_slot
from opentine.commands.json_agent import add_json, child_stdio, emit_record, wants_json
from opentine.commands.key import add_key_parser, cmd_key
from opentine.commands.mcp_proxy import add_mcp_proxy_parser
from opentine.commands.mcp_proxy import cmd_mcp_proxy as _cmd_mcp_proxy
from opentine.commands.mcp_serve import COMMANDS as _MCP_COMMANDS
from opentine.commands.mcp_serve import add_mcp_parser
from opentine.commands.stop_run import add_stop_args, exit_if_halted, halted_metadata, stop_for_run
from opentine.core import Run, RunStatus, StepKind
from opentine.redaction import redact_text, redact_value


def add_record_parser(sub: Any) -> None:
    record = sub.add_parser(
        "record", help="Run a command and record the model calls it makes (local proxy)"
    )
    record.add_argument(
        "--save", metavar="PATH", help="Write the run here instead of .tine_runs/<id>.tine"
    )
    record.add_argument(
        "--force", action="store_true", help="Replace an existing --save destination"
    )
    record.add_argument(
        "--upstream",
        action="append",
        default=[],
        metavar="NAME=URL",
        help="Forward a dialect (openai, anthropic, gemini, azure, ...) to URL",
    )
    record.add_argument(
        "--budget",
        metavar="SUBJECT",
        help="Enforce this subject's budget and model allowlist on every call",
    )
    record.add_argument(
        "--budget-key", metavar="KEY", help="Ed25519 key that signs reservations, spend and denials"
    )
    record.add_argument(
        "--repo",
        metavar="PATH",
        help="The v3 repository holding the budget ledger and stop policy (default .)",
    )
    record.add_argument(
        "--ref",
        metavar="REF",
        help="Also store the run in --repo and point REF at it (no ref moves without it)",
    )
    add_stop_args(record)  # 0.91: read only when the repository has a stop policy
    add_json(record, "the saved run (tine-cli-record-1); the program's stdout goes to stderr")
    record.add_argument("cmd", nargs=argparse.REMAINDER, help="The command to run, after --")
    add_mcp_proxy_parser(sub)
    add_mcp_parser(sub)  # tine mcp serve
    add_proxy_parser(sub)
    add_key_parser(sub)


def build_run(
    command: list[str],
    records: list[dict[str, Any]],
    code: int,
    budget: dict[str, Any] | None = None,
) -> Run:
    from opentine._record_parse import call_steps
    from opentine._record_repeats import repeats, without_usage

    shown = redact_value(command)
    run = Run(user_prompt=" ".join(shown))
    run.metadata["record"] = {"command": shown, "exit_code": code}
    if budget is not None:  # 0.87: the ledger keys this run's spend by budget["run"]
        run.metadata["record"]["budget"] = budget
    run.metadata["capture"] = proxy_marker("record-proxy")  # a claim; verify checks it
    ordered = sorted(records, key=lambda item: item.get("started", 0.0))
    again = repeats(ordered)
    for index, record in enumerate(ordered):
        kind = StepKind.tool if index in again else StepKind.model
        for args in call_steps(record):
            if index in again:  # the response was billed once, by another exchange
                args = without_usage(args, again[index])
            args["inputs"] = redact_value(args["inputs"])
            args["outputs"] = redact_value(args["outputs"])
            if args["error"]:
                args["error"] = redact_value(args["error"])
            run.add_step(kind, **args)
        run.model_info = run.model_info or args["model_info"] or ""
    run.status = RunStatus.completed if code == 0 else RunStatus.failed
    return mark_lenient(run)  # a recorder: one unrepresentable value never loses the run


def cmd_record(args: argparse.Namespace) -> None:
    from opentine import _record_proxy
    from opentine.commands.render import _save_run_receipt

    command = list(args.cmd or [])
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        fail("Name the command to record: tine record -- CMD [ARGS...]")
    if args.ref is not None and not args.repo:
        fail("--ref has no effect without --repo.", USAGE)
    if args.save:
        _require_output_slot(Path(args.save), args.force)
    target = open_repo(args.repo) if args.repo else None  # refused before the child runs
    try:
        overrides = _record_proxy.parse_upstreams(list(getattr(args, "upstream", None) or []))
    except ValueError as exc:
        fail(f"{exc}", USAGE)
    records: list[dict[str, Any]] = []
    stop = stop_for_run(args, args.repo)
    gate, budget = _budget_gate(args)
    server = _record_proxy.start(records.append, overrides, stop_gate(stop, gate))
    try:
        env = _record_proxy.child_env(dict(os.environ), server.port, server.bases)
        try:
            stdio = child_stdio(args)  # 0.99.12: under --json the child's stdout is fd 2
            if stop is None:
                code = subprocess.call(command, env=env, **stdio)
            else:  # 0.91: one killable tree, watched while it runs
                interval = stop.policy["watchdog_s"]
                code = stop.supervised.run(command, env, interval_s=interval, **stdio)
        except OSError as exc:
            shown = _terminal(redact_text(command[0]))
            note(f"[red]Cannot run {shown}:[/] {_terminal(exc.strerror or exc)}")
            code = 127
    finally:
        server.shutdown()
        server.server_close()
    run = build_run(command, records, code, budget)
    halted = halted_metadata(run, stop, run.metadata["record"])
    denied, as_json = (gate.denied if gate is not None else 0), wants_json(args)
    if denied and not as_json:
        console.print(f"[yellow]budget: refused {gate.denied} model call(s); see "
                      f"`tine budget ledger {budget['subject']}`[/]")  # fmt: skip
    output = _save_run_receipt(run, args.save, force=True, quiet=as_json)
    witnessed = witness_save(run, output)
    stored = None if not args.ref else store_in_repo(run, target, args.ref, quiet=as_json)
    if as_json:
        emit_record(run, output, code, witnessed=witnessed, denied=denied, repo=stored)
    elif not witnessed:
        console.print(
            "[yellow]Unwitnessed (assurance T0): run `tine trust proxy keygen` to sign.[/]"
        )
    exit_if_halted(halted)
    raise SystemExit(code)


def open_repo(path: str) -> Any:
    from opentine.repo import Repo

    try:
        return Repo.open(path)
    except (OSError, ValueError) as exc:
        fail(f"{exc}", prefix="tine record: ", cause=exc)


def store_in_repo(run: Run, repo: Any, ref: str, *, quiet: bool) -> dict[str, str]:
    """``--repo --ref``: the recorded run also goes into the repository, under *ref*."""
    try:
        oid = repo.put_run(run, ref=ref).run_id
    except (KeyError, OSError, ValueError) as exc:
        fail(f"Cannot store the run: {exc}", prefix="tine record: ", cause=exc)
    if not quiet:
        console.print(
            f"Repo: {_terminal(str(repo.path))} ref={_terminal(ref)} run={oid}", soft_wrap=True
        )
    return {"path": str(repo.path), "ref": ref, "run": oid}


def stop_gate(stop: Any, gate: Any) -> Any:
    from opentine._stop_runner import StopGate

    return gate if stop is None else StopGate(stop, gate)


def _budget_gate(args: argparse.Namespace) -> tuple[Any, dict[str, Any] | None]:
    """The :class:`opentine._record_budget.RecordBudget` ``--budget`` asks for, if any.

    A subject with no usable repository or key stops here; a ledger that becomes
    unreachable later refuses each call instead (fail closed)."""
    subject = getattr(args, "budget", None)
    if not subject:
        return None, None
    import uuid

    from opentine._budget_policy import subject as check_subject
    from opentine._key_hygiene import ed25519_private
    from opentine._record_budget import RecordBudget
    from opentine.repo import Repo

    if not args.budget_key:
        fail("--budget needs --budget-key: reservations and denials are signed", USAGE)
    try:
        check_subject(subject)
        repo = Repo.open(args.repo or ".")
        key = ed25519_private(args.budget_key)
    except Exception as exc:  # noqa: BLE001 - a repo, key or subject error stops before the child
        fail(f"budget: {exc}", USAGE)
    run = "record:" + uuid.uuid4().hex
    return RecordBudget(repo, subject, key, run=run), {"subject": subject, "run": run}


COMMANDS = {"record": cmd_record, "mcp-proxy": _cmd_mcp_proxy, "proxy": cmd_proxy, "key": cmd_key,
            **_MCP_COMMANDS}  # fmt: skip

__all__ = ["COMMANDS", "add_record_parser", "build_run", "cmd_record"]
