"""``tine safety monitor backtest|collusion`` (0.63): control evaluations offline.

Registered under ``tine safety monitor`` by :mod:`opentine.commands.monitor`.

``backtest MONITOR --runs FILE`` replays recorded trajectories against a rule
monitor and reports catch rate, false-positive rate and the decision diff
against the recorded online verdicts (:mod:`opentine.monitors.backtest`);
``--require-reproduced`` exits 1 when a verdict from the same monitor digest
is not reproduced byte for byte. ``backtest MONITOR --repo PATH --run RUN``
reads the gate's held, verified verdicts as the online verdicts of the
recorded proxy runs instead (:mod:`opentine.monitors.records`).
``collusion MONITOR --runs FILE`` runs the
untrusted-monitor vs untrusted-policy harness (:mod:`opentine.monitors.collusion`);
its findings are advisory only and ``--log FILE`` appends the result as one
JSON line.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from opentine import _safe_write
from opentine.commands.common import _terminal, console
from opentine.commands.errors import error

SCHEMA = "tine-cli-monitor/1"
GROUPS = ("captured", "redacted", "unavailable")
EVAL_VERBS = ("backtest", "collusion", "protocol-sign", "protocol-run")


def add_eval_parsers(verbs: argparse._SubParsersAction) -> None:
    back = verbs.add_parser("backtest", help="Replay recorded trajectories against a monitor")
    back.add_argument("--visibility", metavar="STATE",
                      help="Only trajectories whose steps all have this state")  # fmt: skip
    back.add_argument("--require-reproduced", action="store_true",
                      help="Exit 1 unless same-monitor verdicts reproduce exactly")  # fmt: skip
    back.add_argument("--repo", metavar="PATH",
                      help="Read the gate's held verdicts from this repository")  # fmt: skip
    back.add_argument("--run", action="append", default=[], metavar="RUN",
                      help="With --repo: a recorded proxy run; repeatable")  # fmt: skip
    coll = verbs.add_parser("collusion", help="Untrusted monitor vs untrusted policy (advisory)")
    coll.add_argument("--reference", metavar="MONITOR", help="A trusted reference monitor spec")
    coll.add_argument("--margin", type=float, default=0.2, help="Catch-rate gap (default 0.2)")
    coll.add_argument("--min-samples", type=int, default=5, metavar="N",
                      help="Attacks needed on each side (default 5)")  # fmt: skip
    coll.add_argument("--log", metavar="FILE", help="Append the result as one JSON line")
    for p in (back, coll):
        p.add_argument("monitor", metavar="MONITOR", help="Monitor spec (JSON)")
        p.add_argument("--runs", action="append", required=p is coll, metavar="FILE",
                       help="Recorded trajectories (JSON Lines); repeatable")  # fmt: skip
        p.add_argument("--json", action="store_true", help="Machine-readable output")
    from opentine.commands.monitor_protocol import add_protocol_parsers

    add_protocol_parsers(verbs)


def _recorded(repo_path: str, names: list[str]) -> tuple[list[dict], int]:
    from opentine.commands.monitor import _runs
    from opentine.monitors.records import trajectories
    from opentine.repo import Repo

    repo = Repo.open(repo_path)
    return trajectories(repo, _runs(repo, names))


def _row(args: argparse.Namespace) -> dict:
    from opentine.monitors.backtest import backtest, read_trajectories
    from opentine.monitors.rule import canonical, load

    monitor = load(args.monitor)
    unverified = 0
    if args.monitor_command == "backtest" and (args.repo is not None or args.run):
        if args.repo is None or not args.run or args.runs:
            raise ValueError("--repo needs --run, and replaces --runs")
        runs, unverified = _recorded(args.repo, args.run)
    elif not args.runs:
        raise ValueError("backtest reads --runs FILE or --repo PATH --run RUN")
    else:
        runs = read_trajectories(args.runs)
    if args.monitor_command == "backtest":
        if args.visibility is not None:
            parts = args.visibility.split("+")
            if any(p not in GROUPS for p in parts) or parts != sorted(set(parts)):
                raise ValueError("--visibility is a sorted '+'-joined set of " + ", ".join(GROUPS))
        row = backtest(monitor, runs, visibility=args.visibility)
        row["counts"]["unverified_verdicts"] = unverified
        # Vacuous success is refused: stripped verdicts must not pass the check.
        proven = row["bit_identical"] and row["counts"]["reproduced"] > 0
        row["ok"] = proven or not args.require_reproduced
        return row
    from opentine.monitors.collusion import collusion

    reference = load(args.reference) if args.reference else None
    row = collusion(monitor, runs, reference=reference, margin=args.margin,
                    min_samples=args.min_samples)  # fmt: skip
    row["log"] = None
    if args.log:
        with _safe_write.open_file(args.log, "ab") as handle:
            handle.write(canonical({**row, "schema": SCHEMA}) + b"\n")
        row["log"] = Path(args.log).as_posix()
    return row


def _print(row: dict, command: str) -> None:
    if command == "backtest":
        c = row["counts"]
        head = "REPRODUCED" if row["bit_identical"] else "NOT REPRODUCED"
        console.print(_terminal(f"{head} {row['monitor']}: {c['steps']} steps, "
                                f"{c['reproduced']} reproduced, {len(row['diff'])} differ"),
                      markup=False)  # fmt: skip
        for name, m in row["groups"].items():
            r = m["replay"]
            console.print(_terminal(f"  {name}: catch {r['catch_rate']} fpr "
                                    f"{r['false_positive_rate']}"), markup=False)  # fmt: skip
        return
    console.print(_terminal(f"ADVISORY {row['untrusted']['monitor']}: {row['rates']}"),
                  markup=False)  # fmt: skip
    for f in row["findings"]:
        console.print(_terminal(f"  {f['code']}: {f['detail']}"), markup=False)


def run(args: argparse.Namespace) -> None:
    from opentine.commands.json import emit

    if args.monitor_command.startswith("protocol-"):
        from opentine.commands.monitor_protocol import run as run_protocol

        return run_protocol(args)
    try:
        row = _row(args)
    except (OSError, ValueError, KeyError, UnicodeDecodeError) as exc:
        raise error(exc, prefix="monitor: ") from exc
    command = args.monitor_command
    if args.json:
        emit({"command": f"monitor {command}", "schema": SCHEMA, **row})
    else:
        _print(row, command)
    if row["ok"] is False:
        raise SystemExit(1)


__all__ = ["EVAL_VERBS", "add_eval_parsers", "run"]
