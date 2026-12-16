"""``tine export RUN --format entire --output REPO``: a run as an Entire checkpoint.

``--output`` names the git repository the checkpoint ref is written into (the
layout is :mod:`opentine._entire_export`'s); ``tine import REPO --format
entire`` reads it back. The run is redacted on the way out, exactly as every
other export format is. Flags that only mean something for a document or an
OTLP push (``--force``, ``--compress``, ``--endpoint``, ``--allow-insecure``)
are refused rather than ignored.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from opentine.commands.common import BRAND, _find_run, _terminal, console
from opentine.commands.errors import fail, run_not_found
from opentine.commands.flags import refuse_unhonoured
from opentine.commands.json import emit

#: Export formats whose --output is a git repository, not a document.
REPO_FORMATS = ("entire", "git-ai")


def export_entire(args: argparse.Namespace) -> None:
    from opentine._entire_export import write_checkpoint
    from opentine._graph_serde import run_from_dict, run_to_dict
    from opentine.core import Run

    if args.format == "git-ai":  # notes, not a checkpoint: _cli_git_ai
        from opentine.commands.git_ai import export_git_ai

        return export_git_ai(args)
    refuse_unhonoured(
        args,
        ("force", "compress", "endpoint", "allow_insecure"),
        mode="with --format entire",
        hint="The checkpoint is a ref in the --output git repository.",
    )
    if not args.output:
        fail("--format entire needs --output REPO: the git repository to write.")
    path = _find_run(args.run_id)
    if not path:
        run_not_found(args.run_id)
    repo = Path(args.output)
    try:
        raw = Run.load(path)
        run = run_from_dict(run_to_dict(raw, redact=True), type(raw))
        written = write_checkpoint(repo, run)
    except (OSError, RecursionError, TypeError, ValueError, RuntimeError) as exc:
        fail(f"Export failed: {exc}", cause=exc)
    if getattr(args, "json", False):
        emit({"command": "export", "format": "entire", "run_id": run.id, **written})
        return
    console.print(
        f"[{BRAND}]# Exported[/] {_terminal(run.id)} [{BRAND}]as Entire checkpoint[/] "
        f"{written['checkpoint_id']} -> {_terminal(repo)} {written['ref']}"
    )


__all__ = ["REPO_FORMATS", "export_entire"]
