"""Run, show, cost, and post-hoc price commands."""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path

from rich.table import Table

from opentine._pricing_pass import price_run
from opentine.commands.common import (
    BRAND,
    BRAND_DIM,
    _cost_str,
    _find_run,
    _harness_from_args,
    _runs_dir,
    _terminal,
    console,
)
from opentine.commands.cost_export import handle_cost_export
from opentine.commands.errors import fail, note, run_not_found
from opentine.commands.flags import (
    AUTOSAVE_FLAGS,
    HARNESS_CONFIG_FLAGS,
    _require_output_slot,
    refuse_unhonoured,
)
from opentine.commands.json import emit_cost, emit_show
from opentine.commands.json_pricing import emit_price
from opentine.commands.render import _budget_str, _print_run_tree, _save_run_receipt
from opentine.commands.run_model import cmd_run_model, refuse_model_flags
from opentine.core import Run, short_id
from opentine.harnesses import OpentineHarness


def cmd_run(args: argparse.Namespace) -> None:
    from opentine._stop_tree import supervise
    from opentine.commands.fanout import cmd_run_parallel
    from opentine.commands.stop_run import stop_for_run

    args.stop_runner = stop_for_run(args)  # 0.91: a stop policy refuses a run with no proof
    if supervise(args, args.stop_runner, self_watch=not getattr(args, "model", None)):
        return  # every mode: one watched, killable tree (_stop_tree)
    if cmd_run_parallel(args):
        return
    # --model is checked first so a command line naming two modes is refused by
    # the mode that can see both, rather than half-run by whichever wins here.
    if getattr(args, "model", None):
        cmd_run_model(args)
        return
    refuse_model_flags(args, "without --model")
    if args.harness:
        cmd_run_harness(args)
        return
    if not args.script:
        fail("Provide a Python script, or --harness/--model with --prompt.")
    refuse_unhonoured(
        args,
        (*AUTOSAVE_FLAGS, "prompt", *HARNESS_CONFIG_FLAGS),
        mode="without --harness",
        hint=(
            "A script builds its own Run, which tine sees only once the script has "
            "finished; use --save PATH to choose where that run is written."
        ),
    )
    script = Path(args.script)
    if not script.exists():
        fail(f"File not found: {script}")
    spec = importlib.util.spec_from_file_location("__tine_script__", str(script))
    if spec is None or spec.loader is None:
        if script.suffix == ".tine":
            fail(f"{script} is a run file, not a script: use `tine show` or `tine replay`")
        fail(f"{script} is not a Python script: `tine run` takes a .py file")
    console.print(f"[{BRAND}]# Running {_terminal(script.name)}...[/]\n")
    module = importlib.util.module_from_spec(spec)
    sys.modules["__tine_script__"] = module
    spec.loader.exec_module(module)
    run = next(
        (getattr(module, name) for name in dir(module) if isinstance(getattr(module, name), Run)),
        None,
    )
    if run is None:
        fail("No Run object found in script.")
    _save_run_receipt(run, args.save, args.force)


def cmd_run_harness(args: argparse.Namespace) -> None:
    task = args.prompt or args.script
    if not task:
        fail("--prompt is required when running a harness.")
    autosave_path = getattr(args, "autosave", None)
    if not autosave_path:
        # Autosaver.enabled is False without a path, so a throttle on its own
        # checkpoints nothing at all: refuse it instead of dropping it.
        refuse_unhonoured(
            args,
            ("autosave_interval", "autosave_seconds"),
            mode="without --autosave",
            hint="A checkpoint throttle needs a destination; pass --autosave PATH.",
        )
    interval = getattr(args, "autosave_interval", 0) or 0
    seconds = getattr(args, "autosave_seconds", 0.0) or 0.0
    growth = 0.0
    if autosave_path and not interval and not seconds:
        # Every harness output line is a step, and each checkpoint re-saves the
        # whole run: "every step" was O(n^2) in output the agent controls. The
        # default checkpoints at most every 2 s and only after 25% growth.
        interval, seconds, growth = 1, 2.0, 0.25
    wrapped = OpentineHarness(
        _harness_from_args(args),
        autosave_path=autosave_path,
        autosave_steps=interval,
        autosave_seconds=seconds,
        autosave_growth=growth,
    )
    output = Path(args.save) if args.save else None
    if output:
        # Before the agent starts, not at the receipt: run_sync checkpoints into
        # this very path, so by the time the tail writes, the artifact sitting
        # there is already this run's own. Now is the last moment the file is
        # still the user's older one -- and the first moment they can be told.
        _require_output_slot(output, args.force)
    try:
        run = wrapped.run_sync(task, context={"cwd": args.cwd}, save_path=output)
    except Exception as exc:
        run = wrapped.run
        if run is not None:
            output = output or (_runs_dir() / f"{run.id}.tine")
            try:
                run.save(output, lenient=True)
            except (OSError, ValueError) as save_exc:
                note(f"[red]Could not save the run:[/] {_terminal(save_exc)}")
            _print_run_tree(run)
        fail(f"Harness failed: {exc}", cause=exc)
    # force, because the slot was claimed above: the file now at --save is the
    # checkpoint this run just wrote, and refusing to finish writing it would
    # leave the user a half-written artifact instead of a receipt.
    _save_run_receipt(run, args.save, force=True)


def _loaded_run(run_id: str) -> tuple[Path, Run]:
    """Resolve a run reference to its artifact, or refuse with the one message."""
    path = _find_run(run_id)
    if not path:
        run_not_found(run_id)
    try:
        return path, Run.load(path)
    # KernelError is a ValueError. A refusing artifact is a typed refusal here,
    # never a traceback: the exception text is artifact-derived, and Python's
    # default hook printed it raw (escape sequences and all) onto the terminal.
    except KeyError:  # a repository folder with no run on heads/main yet
        if not path.is_dir():
            raise
        run_not_found(run_id)
    except (OSError, RecursionError, ValueError) as exc:
        reason = "unreadable" if isinstance(exc, OSError) else "corrupt"
        fail(f"Cannot load run {path}: {exc}", cause=exc, reason=reason)


def cmd_show(args: argparse.Namespace) -> None:
    from opentine._assurance import assess, line

    path, run = _loaded_run(args.run_id)
    folder = Path(path).is_dir()  # a repository: no run file to assess, as for a ref
    tier = assess(path)  # the verified tier, never the run's own claim
    if getattr(args, "json", False):
        emit_show(run, path, tier)
        return
    _print_run_tree(run)
    if not folder:
        console.print(line(tier))


def cmd_cost(args: argparse.Namespace) -> None:
    _, run = _loaded_run(args.run_id)
    if handle_cost_export(args, run):  # --otlp / --statement / --verify-statement
        return
    if getattr(args, "json", False):
        # Same exit status as the human path: a breached budget is a failure.
        if emit_cost(run):
            raise SystemExit(1)
        return
    breakdown = run.cost_breakdown()
    console.print(
        f"[{BRAND}]# Cost[/] {_terminal(short_id(run.id))} "
        f"total={_cost_str(breakdown.total_cost)} "
        f"tokens={breakdown.total_tokens} "
        f"(in {breakdown.input_tokens} / out {breakdown.output_tokens})"
    )
    for title, values in (("By model", breakdown.by_model), ("By step kind", breakdown.by_kind)):
        if not values:
            continue
        table = Table(title=title, border_style=BRAND_DIM)
        table.add_column(title.removeprefix("By ").title())
        table.add_column("Cost", justify="right")
        for name, cost in sorted(values.items(), key=lambda item: item[1], reverse=True):
            table.add_row(_terminal(name or "-"), _cost_str(cost))
        console.print(table)
    if run.budget():
        console.print(f"[{BRAND_DIM}]Budget:[/] {_budget_str(run.budget())}")
    state = run.metadata.get("budget_state")
    if isinstance(state, dict) and state.get("breached"):
        fail(
            f"Over budget: {state.get('dimension')} {state.get('incurred')} > {state.get('limit')}"
        )


def cmd_price(args: argparse.Namespace) -> None:
    """Re-price a recorded run from the catalog, without touching the artifact.

    The sibling of ``tine cost``, not a duplicate of it: ``cost`` sums the price
    each step *recorded at capture*, so an imported or uncosted run sums to
    $0.00; ``price`` recomputes from (provider, model, usage) and therefore also
    prices imported runs, and re-prices any run under a corrected or past
    catalog. A step no rate card covers is reported unknown, never as free.
    """
    _, run = _loaded_run(args.run_id)
    try:
        pricing = price_run(run, effective_at=getattr(args, "at", None))
    except ValueError as exc:
        fail(f"Cannot price: {exc}", cause=exc)
    if getattr(args, "json", False):
        emit_price(run, pricing)
        return
    console.print(
        f"[{BRAND}]# Price[/] {_terminal(short_id(run.id))} "
        f"total={_cost_str(pricing.total_cost)} "
        f"priced={pricing.priced_steps} unknown={pricing.unknown_steps} "
        f"[{BRAND_DIM}]at[/] {_terminal(pricing.effective_at)}"
    )
    if pricing.by_model:
        table = Table(title="By model (post-hoc)", border_style=BRAND_DIM)
        table.add_column("Model")
        table.add_column("Cost", justify="right")
        for name, cost in sorted(pricing.by_model.items(), key=lambda item: item[1], reverse=True):
            table.add_row(_terminal(name or "-"), _cost_str(cost))
        console.print(table)
    if pricing.unknown_models:
        console.print(
            f"[yellow]Unpriced:[/] {_terminal(', '.join(pricing.unknown_models))} "
            f"[{BRAND_DIM}](no rate card; unknown, not free)[/]"
        )
    console.print(f"[{BRAND_DIM}]Catalog:[/] {_terminal(pricing.catalog_id)}")
