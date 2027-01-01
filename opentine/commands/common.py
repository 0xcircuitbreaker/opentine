"""Shared CLI state, run lookup, harness construction, and compact labels."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from itertools import islice
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.text import Text

from opentine import _safe_write
from opentine._actions_calls import Calls
from opentine._graph_fork_slice import retained_closure
from opentine._step_text import MAX_SHOWN_ARGUMENT, step_text
from opentine.commands.text import displayable
from opentine.core import Run, StepKind, short_id
from opentine.harnesses import (
    HARNESS_CLASSES,
    ClaudeCodeHarness,
    CodexCLIHarness,
    GenericHarness,
)
from opentine.index import RunIndex

if sys.platform == "win32":
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")

BRAND = "#d4a574"
BRAND_DIM = "#a37e55"
STEP_ICONS = {
    StepKind.think: ("[bold bright_yellow]*[/]", "bright_yellow"),
    StepKind.tool: (f"[bold {BRAND}]>[/]", BRAND),
    StepKind.model: ("[bold cyan]#[/]", "cyan"),
    StepKind.done: ("[bold green]+[/]", "green"),
    StepKind.error: ("[bold red]x[/]", "red"),
}


class _Console(Console):
    """Wraps at the edge of a terminal only: a file or pipe gets whole lines."""

    def print(self, *objects: Any, **options: Any) -> None:
        if not self.is_terminal and all(isinstance(item, (str, Text)) for item in objects):
            options.setdefault("soft_wrap", True)
        super().print(*objects, **options)


# Colour on a terminal only (and honor NO_COLOR). emoji=False: escaping leaves ":warning:"-style
# shortcodes in artifact text live.
console: Console = _Console(emoji=False)
RUNS_DIR = Path(".tine_runs")
MAX_CLI_SCAN_RUNS = 5_000
#: Every ``--harness`` name: the two dedicated parsers, ``generic`` (any command),
#: and each catalogued agent CLI (``opentine.harnesses._harness_catalog``).
HARNESS_FACTORIES = {
    "claude-code": ClaudeCodeHarness,
    "codex": CodexCLIHarness,
    "generic": GenericHarness,
    **HARNESS_CLASSES,
}


def _runs_dir(create: bool = True) -> Path:
    """The runs directory; a command that only reads passes ``create=False``."""
    if create:
        _safe_write.make_dir(RUNS_DIR)
    return RUNS_DIR


def _find_run(run_id: str) -> Path | None:
    direct = Path(run_id)
    if direct.exists():
        return direct
    root = _runs_dir(create=False).resolve()

    def confined(file: Path) -> Path | None:
        try:
            resolved = file.resolve(strict=True)
            resolved.relative_to(root)
        except (OSError, RuntimeError, ValueError):
            return None
        return resolved if resolved.is_file() and resolved.suffix == ".tine" else None

    exact = confined(root / f"{run_id}.tine")
    if exact:
        return exact
    scanned = list(islice(root.glob("*.tine"), MAX_CLI_SCAN_RUNS + 1))
    if len(scanned) > MAX_CLI_SCAN_RUNS:
        return None
    files = [found for file in sorted(scanned) if (found := confined(file))]
    exact = [file for file in files if file.stem == run_id]
    if len(exact) == 1:
        return exact[0]
    prefixes = [file for file in files if file.stem.startswith(run_id)]
    if len(prefixes) == 1:
        return prefixes[0]
    if len(prefixes) > 1:
        return None  # Fail closed instead of selecting a nondeterministic signing target.
    entry = RunIndex.open(root).lookup(run_id)
    if entry:
        try:
            candidate = (root / entry.file).resolve()
            candidate.relative_to(root)
        except (OSError, RuntimeError, ValueError):
            return None
        if candidate.is_file() and candidate.suffix == ".tine":
            return candidate
    return None


def _index_update(path: str | Path | None) -> None:
    if not path:
        return
    try:
        RunIndex.open(_runs_dir()).update_from_file(path)
    except Exception:
        pass


def resolve_run(repo, value: str) -> str:
    """The object id a ref name or object id names, else ``KeyError`` saying so."""
    from opentine.repository.ops import resolve_target

    try:
        return resolve_target(repo, value)
    except KeyError:
        raise KeyError(f"cannot resolve {value}: no such ref or run") from None


def _harness_from_args(args: argparse.Namespace):
    factory = HARNESS_FACTORIES[args.harness]
    command = shlex.split(args.harness_command) if args.harness_command else None
    if args.harness == "generic" and not command:
        raise SystemExit(f"--harness-command is required for {args.harness}")
    return factory(
        command=command,
        extra_args=args.harness_arg or (),
        cwd=args.cwd,
        login_env=args.harness_login_env,
        env_allowlist=args.harness_env or (),
        timeout_seconds=args.harness_timeout,
        max_output_chars=args.harness_max_output,
        max_events=args.harness_max_events,
        max_line_bytes=args.harness_max_line_bytes,
    )


def _resolve_step_ref(run: Run, ref: str | None) -> str:
    if ref is None:
        if not run.steps:
            raise ValueError("Run has no steps")
        return run.steps[-1].id
    if ref.isdigit():
        index = int(ref)
        if index < 0 or index >= len(run.steps):
            raise ValueError(f"Step index {index} out of range (0-{len(run.steps) - 1})")
        return run.steps[index].id
    return run.graph.resolve(ref)


def _run_context(run: Run, from_step: str | None = None) -> dict:
    steps = run.steps
    if from_step is not None:
        # A fork/rerun's context is the history LEADING TO the fork point (its
        # ancestor closure), not the discarded future after it. retained_closure is
        # the same helper `fork`/`expected_slice` use, so the recorded context, the
        # child graph, and `--verify`'s expected slice cannot disagree.
        keep = retained_closure(run, run.graph.resolve(from_step))
        steps = [step for step in steps if step.id in keep]
    return {
        "from_step": from_step,
        "source_run": run.id,
        "steps": [
            {
                "id": step.id,
                "inputs": step.inputs,
                "kind": step.kind.value,
                "outputs": step.outputs,
                "short_id": short_id(step.id),
            }
            for step in steps
        ],
    }


def _display_value(value) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, sort_keys=True)
    except TypeError:
        return repr(value)


def _terminal(value, *, multiline: bool = False) -> str:
    """Escape Rich markup and remove terminal control bytes from untrusted text."""
    raw = str(value).encode("utf-8", "replace").decode("utf-8")
    cleaned: list[str] = []
    for character in raw:
        if character == "\n" and multiline:
            cleaned.append(character)
        elif character in {"\n", "\t"}:
            cleaned.append(" ")
        elif displayable(character):
            cleaned.append(character)
    return escape("".join(cleaned))


def _step_label(step, inputs: dict | None = None) -> Text:
    """One line for *step*; *inputs* are a tool step's own, completed by :class:`Calls`."""
    icon, _ = STEP_ICONS.get(step.kind, ("o", "white"))
    if step.kind == StepKind.tool:
        inputs = Calls().inputs(step) if inputs is None else inputs
        name, arguments = inputs.get("name", ""), inputs.get("arguments", inputs.get("input", {}))
        if isinstance(arguments, dict):
            rendered = ", ".join(
                f"{_terminal(key)}={_terminal(_display_value(value)[:MAX_SHOWN_ARGUMENT])}"
                for key, value in arguments.items()
            )
        else:
            rendered = _terminal(_display_value(arguments))
        label = (
            f"{icon} [dim]{_terminal(step.short_id)}[/] [bold]tool[/]  "
            f"{_terminal(_display_value(name))}({rendered})"
        )
    elif text := step_text(step):
        preview = _display_value(text)[:80].replace("\n", " ")
        label = (
            f"{icon} [dim]{_terminal(step.short_id)}[/] "
            f'[bold]{step.kind.value}[/]  "{_terminal(preview)}"'
        )
    else:
        label = f"{icon} [dim]{_terminal(step.short_id)}[/] [bold]{step.kind.value}[/]"
    return Text.from_markup(label, emoji=False)  # shortcodes in step text stay literal


def _cost_str(cost: float) -> str:
    return f"${cost:.4f}" if cost < 0.01 else f"${cost:.3f}"


def _hex12(digest: str) -> str:
    """The first 12 hex digits of ``HEX`` or ``run:sha256:HEX``."""
    return _terminal(digest.rpartition(":")[2][:12])
