"""Fork, diff, and resume commands."""

from __future__ import annotations

import argparse
from pathlib import Path

from opentine._artifact_io import artifact_signature, read_artifact_json
from opentine._fork_edit import apply_edit, edit_intent, parse_edits
from opentine.commands.common import (
    BRAND,
    _find_run,
    _harness_from_args,
    _resolve_step_ref,
    _run_context,
    _runs_dir,
    _terminal,
    console,
)
from opentine.commands.errors import fail, not_found, run_not_found
from opentine.commands.flags import HARNESS_CONFIG_FLAGS, _require_output_slot, refuse_unhonoured
from opentine.commands.json_agent import emit_fork, emit_resume, wants_json
from opentine.commands.json_flow import drift_payload, emit_diff, identical
from opentine.commands.render import _print_diff_table, _print_run_tree
from opentine.core import Run, short_id
from opentine.harnesses import OpentineHarness


def _refuse_ignored_fork_flags(args: argparse.Namespace) -> None:
    if not args.harness:
        refuse_unhonoured(
            args,
            ("prompt", *HARNESS_CONFIG_FLAGS),
            mode="without --harness",
            hint="A plain fork only copies recorded steps; add --harness with --prompt.",
        )
    elif not args.prompt:
        refuse_unhonoured(
            args,
            HARNESS_CONFIG_FLAGS,
            mode="without --prompt",
            hint="--harness alone only records the harness to continue with later.",
        )


def cmd_fork(args: argparse.Namespace) -> None:
    _refuse_ignored_fork_flags(args)
    path = _find_run(args.run_id)
    if not path:
        run_not_found(args.run_id)
    run = Run.load(path)
    try:
        step_id = _resolve_step_ref(run, args.from_step)
    except (KeyError, ValueError) as exc:
        fail(f"{exc}", cause=exc)
    step = run.get_step(step_id)
    if step is None:
        not_found(f"Step not found: {step_id}", "step")
    try:
        edits = parse_edits(args)
    except ValueError as exc:
        fail(f"{exc}", cause=exc)
    intent = {"harness": args.harness, "prompt": args.prompt}
    if edits:  # additive: an unedited fork keeps the intent (and so the id) it always had
        intent.update(edit_intent(step.id, edits))
    forked = run.fork(step.id, intent=intent)
    tip, context_run = step.id, run
    if edits:
        try:
            tip, context_run = apply_edit(forked, step.id, edits), forked
        except ValueError as exc:
            fail(f"{exc}", cause=exc)
    output = Path(args.save or (_runs_dir() / f"{forked.id}.tine"))
    _require_output_slot(output, args.force)
    if args.harness:
        forked.metadata["next_harness"] = args.harness
        if args.prompt:
            wrapper = OpentineHarness(_harness_from_args(args), run=forked)
            try:
                forked = wrapper.run_sync(
                    args.prompt,
                    context={
                        **_run_context(context_run, from_step=tip),
                        "fork_point": step.id,
                        "forked_from": run.id,
                    },
                    save_path=output,
                )
            except Exception as exc:
                forked.save(output)
                fail(f"Harness failed after fork: {exc}", cause=exc)
    forked.save(output)
    edited = forked.metadata["edit"]["edited_step"] if edits else tip
    if wants_json(args):
        return emit_fork(run, forked, step.id, output, edited if edits else None)
    console.print(
        f"[{BRAND}]# Forked[/] {_terminal(short_id(run.id))} -> "
        f"{_terminal(short_id(forked.id))} from {_terminal(short_id(step.id))}"
    )
    if edits:
        paths = ", ".join(change["path"] for change in forked.metadata["edit"]["changes"])
        console.print(f"Edited step -> {_terminal(short_id(edited))}: {_terminal(paths)}")
    _print_run_tree(Run.load(output))  # an imported run's new steps are renamed when saved


def cmd_diff(args: argparse.Namespace) -> None:
    """Compare two legacy artifacts: the table by default, JSON and a status on request.

    The comparison is only computed for the flags that need it, so a plain
    ``tine diff`` is exactly the table it has always printed and still exits 0 —
    the drift object and the exit status are additions, not a new default.
    """
    left, right = _find_run(args.run_a), _find_run(args.run_b)
    if not left or not right:
        missing = args.run_a if not left else args.run_b
        run_not_found(missing)
    as_json, gate = getattr(args, "json", False), getattr(args, "exit_code", False)
    left_run, right_run = Run.load(left), Run.load(right)
    comparison = left_run.diff(right_run) if as_json or gate else None
    if as_json:
        same = emit_diff(left_run, right_run, (left, right), comparison)
    else:
        _print_diff_table(left_run, right_run)
        same = comparison is None or identical(drift_payload(comparison))
    # git-diff semantics, and only ever 1: argparse owns 2 for a usage error.
    if gate and not same:
        raise SystemExit(1)


def cmd_resume(args: argparse.Namespace) -> None:
    path = _find_run(args.run_id)
    if not path:
        run_not_found(args.run_id)
    run = Run.load(path)
    if not run.manifest.get("resume", False):
        kind = run.manifest.get("kind", "unknown")
        fail(f"Run is not resumable: manifest kind={repr(kind)}.")
    resumed = Run.resume(path)
    # Resume rewrites the artifact in place, and a plain save drops any signature
    # (re-signing is an explicit act). Say so, as ``tine tag`` does.
    signed = Path(path).is_file() and bool(artifact_signature(read_artifact_json(path)))
    if wants_json(args):
        resumed.save(path)
        return emit_resume(resumed, path, signature_removed=signed)
    console.print(
        f"[{BRAND}]# Loaded resumable run[/] {_terminal(short_id(resumed.id))} "
        f"({len(resumed.steps)} steps)"
    )
    _print_run_tree(resumed)
    resumed.save(path)
    if signed:
        console.print(
            "[yellow]Signature removed[/] by this resume; re-run [bold]tine sign[/] to restore it."
        )
