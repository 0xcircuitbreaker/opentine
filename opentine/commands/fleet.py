"""``tine fleet up|status|stop|cost|record|resume|logs|send``: run a declared fleet.

``up fleet.toml --trust`` reviews-then-trusts the manifest's exact bytes and
runs its members (``--dry-run`` lists them); ``status [ID]`` shows members
(``--repo``: the ``tine fan-out`` records); ``stop ID`` kills every member's
process tree; ``cost ID`` sums reported costs (``cost --repo PATH RUN``: a fleet
from ``tine import --fleet``, shared steps once). ``--dir`` is the state
directory. ``record`` is in ``_cli_fleet_record``; ``resume``, ``logs`` and
``send`` in :mod:`opentine.commands.fleet_ops`. Also registers ``tine task`` and
the research command groups.
"""

from __future__ import annotations

import argparse
import io
import json
import sys
from collections.abc import Callable
from pathlib import Path

from opentine.commands.auditor import COMMANDS as AUDITOR_COMMANDS
from opentine.commands.auditor import add_auditor_parser
from opentine.commands.budget import COMMANDS as BUDGET_COMMANDS
from opentine.commands.budget import add_budget_parser
from opentine.commands.common import BRAND, _terminal, console
from opentine.commands.containment import COMMANDS as CONTAINMENT_COMMANDS
from opentine.commands.containment import add_containment_parser
from opentine.commands.elicit import COMMANDS as ELICIT_COMMANDS
from opentine.commands.elicit import add_elicit_parser
from opentine.commands.errors import error
from opentine.commands.experiment import COMMANDS as EXPERIMENT_COMMANDS
from opentine.commands.experiment import add_experiment_parser
from opentine.commands.inspect import COMMANDS as INSPECT_COMMANDS
from opentine.commands.inspect import add_inspect_parser
from opentine.commands.integrity import COMMANDS as INTEGRITY_COMMANDS
from opentine.commands.integrity import add_integrity_parser
from opentine.commands.keys import COMMANDS as KEYS_COMMANDS
from opentine.commands.keys import add_keys_parser
from opentine.commands.lineage import COMMANDS as LINEAGE_COMMANDS
from opentine.commands.lineage import add_lineage_parser
from opentine.commands.loop import COMMANDS as LOOP_COMMANDS
from opentine.commands.loop import add_loop_parser
from opentine.commands.merge_history import COMMANDS as MERGE_HISTORY_COMMANDS
from opentine.commands.merge_history import add_merge_history_parser
from opentine.commands.monitor import COMMANDS as MONITOR_COMMANDS
from opentine.commands.monitor import add_monitor_parser
from opentine.commands.oversight import COMMANDS as OVERSIGHT_COMMANDS
from opentine.commands.oversight import add_oversight_parser
from opentine.commands.query import COMMANDS as QUERY_COMMANDS
from opentine.commands.query import add_query_parser
from opentine.commands.sabotage import COMMANDS as SABOTAGE_COMMANDS
from opentine.commands.sabotage import add_sabotage_parser
from opentine.commands.task import COMMANDS as TASK_COMMANDS
from opentine.commands.task import add_task_parser
from opentine.commands.uplift import COMMANDS as UPLIFT_COMMANDS
from opentine.commands.uplift import add_uplift_parser


def add_fleet_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("fleet", help="Run a declared fleet of agents (fleet.toml)")
    from opentine.commands.fleet_record import add_record_args

    actions = ("up", "status", "stop", "cost", "record", "resume", "logs", "send")
    parser.add_argument("action", choices=actions, help="What to do with the fleet")
    parser.add_argument("target", nargs="?", help="fleet.toml (up), a fleet ID, or a RUN")
    parser.add_argument("--trust", action="store_true", help="Trust this manifest's exact bytes")
    parser.add_argument("--dry-run", action="store_true", help="up: list members, run nothing")
    parser.add_argument("--dir", metavar="DIR", help="Fleet state directory")
    parser.add_argument("--repo", metavar="PATH", help="cost: an imported fleet; status: fan-outs")
    parser.add_argument("--id", metavar="ID", help="resume: the fleet to resume")
    parser.add_argument("--member", metavar="KEY", help="logs/send: one member (key or name)")
    parser.add_argument("--message", metavar="TEXT", help="send: the steer message")
    parser.add_argument("--json", action="store_true", help="Machine-readable output")
    add_record_args(parser)
    add_task_parser(subparsers)
    add_keys_parser(subparsers)  # 0.58: tine key lint
    add_loop_parser(subparsers)  # 0.58: tine loop stop|status
    add_lineage_parser(subparsers)  # 0.58: tine lineage record|check|graph|why|archive|index
    add_integrity_parser(subparsers)  # 0.60: tine safety integrity check|pin|sign
    add_monitor_parser(subparsers)  # 0.63: tine safety monitor verdicts, gate, backtests
    add_oversight_parser(subparsers)  # 0.64: tine safety oversight queue, approve, reject
    add_inspect_parser(subparsers)  # 0.64: tine eval inspect import|export|metr|sign|verify
    add_auditor_parser(subparsers)  # 0.65: tine eval auditor import-petri, blind audit games
    add_query_parser(subparsers)  # 0.65: tine query SQL, tine query index
    add_experiment_parser(subparsers)  # 0.67: tine study experiment sign|check, study reproduce
    add_elicit_parser(subparsers)  # 0.68: tine study elicit link|report
    add_sabotage_parser(subparsers)  # 0.68: tine study sabotage record|report
    add_merge_history_parser(subparsers)  # 0.69: tine merge-history snapshot|plan|apply|verify
    add_budget_parser(subparsers)  # 0.69: tine budget sign-policy|apply|record|status|check
    add_containment_parser(subparsers)  # 0.69: tine safety containment record|check|scan
    add_uplift_parser(subparsers)  # 0.73: tine study uplift suite|record|horizon|compare


def _fail(message: object) -> SystemExit:
    return error(message, prefix="fleet: ")


def _up(args: argparse.Namespace) -> int:
    from opentine.fleet import _manifest, _runner

    if not args.target:
        raise _fail("up needs a fleet.toml")
    path = Path(args.target)
    if args.dry_run:
        with open(path, "rb") as handle:
            fleet = _manifest.parse(handle.read(_manifest.MAX_BYTES + 1), path)
        rows = []
        for row in _runner.plan(fleet):
            agent = next(a for a in fleet.agents if a.name == row["vary"]["agent"])
            rows.append({"key": row["key"], "agent": agent.name, "role": agent.role,
                         "argv": list(agent.argv)})  # fmt: skip
        if args.json:
            out = {"command": "fleet up", "dry_run": True, "fleet": fleet.name, "members": rows}
            sys.stdout.write(json.dumps(out) + "\n")
        for row in [] if args.json else rows:
            console.print(f"  [{row['key']}] {row['agent']} ({row['role']}): {row['argv']}",
                          markup=False)  # fmt: skip
        return 0
    fleet = _manifest.load(path, trust_now=args.trust)
    state = _runner.create(fleet)
    if not args.json:
        count = len(state.data["members"])
        console.print(f"[{BRAND}]# Fleet[/] {fleet.name} id {state.id} ({count} "
                      f"members, {fleet.layout}); stop with: tine fleet stop {state.id} --dir "
                      f"{_terminal(state.directory)}")  # fmt: skip
        return _runner.run(fleet, state)
    code = _runner.run(fleet, state, out=io.StringIO())  # progress lines would corrupt JSON
    out = {"command": "fleet up", "dry_run": False, "fleet": fleet.name, "id": state.id,
           "exit_code": code, "members": state.data["members"]}  # fmt: skip
    sys.stdout.write(json.dumps(out) + "\n")
    return code


def _directory(args: argparse.Namespace) -> Path:
    from opentine.fleet._runner import STATE_DIR

    return Path(args.dir or STATE_DIR)


def _status(args: argparse.Namespace) -> int:
    from opentine.parallel._state import State

    kind, directory = "fleet", _directory(args)
    if args.repo:  # `status --repo PATH`: the repository's `tine fan-out` records
        from opentine.repo import Repo

        kind, directory = "fan-out", Repo.open(args.repo).path / "fanouts"
    ids = [args.target] if args.target else sorted(p.stem for p in directory.glob("*.json"))
    rows = []
    for fleet_id in ids:
        state = State.load(directory, fleet_id)
        if state.data["source"].get("kind") != kind:
            continue
        rows.append({"id": fleet_id, "name": state.data["source"].get("name"),
                     "members": state.data["members"]})  # fmt: skip
    if args.json:
        noun = "fanout" if args.repo else "fleet"
        out = {"command": f"{noun} status", f"{noun}s": rows}
        sys.stdout.write(json.dumps(out) + "\n")
        return 0
    for row in rows:
        console.print(f"[{BRAND}]{row['id']}[/] {_terminal(row['name'])}")
        for member in row["members"]:
            cost = f" ${_terminal(member['cost'])}" if member["cost"] is not None else ""
            agent, status = _terminal(member["vary"]["agent"]), _terminal(member["status"])
            console.print(f"  [{_terminal(member['key'])}] {agent:<20} "
                          f"{status:<8}{cost}", markup=False)  # fmt: skip
    return 0


def _cost(args: argparse.Namespace) -> int:
    if args.repo:
        from opentine._import_fleet import fleet_cost
        from opentine.repo import Repo

        repo = Repo.open(args.repo)
        try:
            run_id = repo.read_ref(args.target or "") or args.target
        except ValueError:
            run_id = args.target
        run = repo.load_run(run_id)
        manifest = run.metadata.get("opentine.fleet") if isinstance(run.metadata, dict) else None
        if not isinstance(manifest, dict) or "members" not in manifest:
            raise _fail("that run is not the root of an imported fleet")
        total, unknown, fleet_id = fleet_cost(repo, manifest), 0, manifest["root"]
    else:
        from opentine.fleet._runner import cost
        from opentine.parallel._state import State

        state = State.load(_directory(args), args.target or "")
        (total, unknown), fleet_id = cost(state), state.id
    if args.json:
        out = {"command": "fleet cost", "fleet": fleet_id, "cost_usd": str(total),
               "unknown_members": unknown}  # fmt: skip
        sys.stdout.write(json.dumps(out) + "\n")
    else:
        note = f" ({unknown} member(s) reported no cost)" if unknown else ""
        console.print(f"fleet {_terminal(fleet_id)}: ${_terminal(total)}{note}")
    return 0


def cmd_fleet(args: argparse.Namespace) -> None:
    try:
        if args.action == "up":
            raise SystemExit(_up(args))
        if args.action == "status":
            raise SystemExit(_status(args))
        if args.action == "cost":
            raise SystemExit(_cost(args))
        if args.action == "record":
            from opentine.commands.fleet_record import record

            raise SystemExit(record(args))
        if args.action in ("resume", "logs", "send"):
            from opentine.commands import fleet_ops as ops

            if args.action == "resume":
                raise SystemExit(ops.resume(args))
            raise SystemExit(getattr(ops, args.action)(args, _directory(args)))
        from opentine.fleet._runner import request_stop

        path = request_stop(_directory(args), args.target or "")
        console.print(f"stop requested: {_terminal(path)}")
    except (OSError, ValueError) as exc:
        raise _fail(exc) from exc


COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {
    "fleet": cmd_fleet,
    **TASK_COMMANDS,
    **KEYS_COMMANDS,
    **LOOP_COMMANDS,
    **LINEAGE_COMMANDS,
    **INTEGRITY_COMMANDS,
    **MONITOR_COMMANDS,
    **OVERSIGHT_COMMANDS,
    **INSPECT_COMMANDS,
    **AUDITOR_COMMANDS,
    **QUERY_COMMANDS,
    **EXPERIMENT_COMMANDS,
    **ELICIT_COMMANDS,
    **SABOTAGE_COMMANDS,
    **MERGE_HISTORY_COMMANDS,
    **BUDGET_COMMANDS,
    **CONTAINMENT_COMMANDS,
    **UPLIFT_COMMANDS,
}

__all__ = ["COMMANDS", "add_fleet_parser", "cmd_fleet"]
