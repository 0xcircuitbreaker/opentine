"""``tine dataset add|import|export|show``: eval datasets as JSON Lines (0.45).

0.75 adds ``contrib-redact|check|withdraw`` (:mod:`opentine.commands.dataset_contrib`).

0.60 adds sealed holdouts (``seal|unseal|exposure``, :mod:`opentine.commands.holdout`) and
``canary-add|canary-list|canary-check|contamination`` (:mod:`opentine.commands.canary`).
0.75 adds ``curate|justify|versions|verify-version``
(:mod:`opentine.commands.dataset_curate`): signed dataset versions from runs.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from opentine.commands.canary import VERBS as CANARY_VERBS
from opentine.commands.canary import cmd_canary
from opentine.commands.errors import ERROR, NOT_FOUND, USAGE, fail

FORMATS = ("jsonl", "hf")


def add_dataset_parser(sub: Any) -> None:
    dataset = sub.add_parser("dataset", help="Build eval datasets: add, import, export, show")
    verbs = dataset.add_subparsers(dest="dataset_command", required=True)
    add = verbs.add_parser("add", help="Append an item to a JSONL dataset (created if absent)")
    add.add_argument("dataset", metavar="DATASET.jsonl", help="The dataset file to append to")
    add.add_argument("--from-run", required=True, metavar="RUN", help="Run whose prompt/answer")
    add.add_argument("--repo", help="Resolve RUN in this v3 repository")
    add.add_argument("--id", dest="item_id", metavar="ID", help="Item id (default: from the run)")
    add.add_argument("--expected", metavar="TEXT", help="The reference answer for scorers")
    add.add_argument("--tombstones", metavar="FILE", help="Refuse a run tombstoned here (0.75)")
    importer = verbs.add_parser("import", help="Read a JSONL file or a local HF dataset folder")
    importer.add_argument("source", metavar="SRC", help="The JSONL file or HF folder to read")
    exporter = verbs.add_parser("export", help="Write a dataset as JSONL or an HF folder")
    exporter.add_argument("dataset", metavar="DATASET.jsonl", help="The dataset file to export")
    for verb in (importer, exporter):
        verb.add_argument("--format", choices=FORMATS, default="jsonl",
                          help="jsonl (default) or hf, a Hugging Face dataset folder")  # fmt: skip
        verb.add_argument("--out", required=True, metavar="PATH",
                          help="The file or folder to write")  # fmt: skip
        verb.add_argument("--split", default="train", help="HF split name (default: train)")
    for name in ("id", "input", "expected"):
        importer.add_argument(f"--{name}-field", default=name, help=f"HF column for {name}")
    show = verbs.add_parser("show", help="Item count and digest of a dataset")
    show.add_argument("dataset", metavar="DATASET.jsonl", help="The dataset file to describe")
    from opentine.commands.holdout import add_holdout_parsers

    sealed = add_holdout_parsers(verbs)  # 0.60: sealed holdouts
    for verb in (add, importer, exporter, show, *sealed):
        verb.add_argument("--json", action="store_true", help="Print a JSON object")
    from opentine.commands.canary import add_canary_verbs

    add_canary_verbs(verbs)  # 0.60: canaries and contamination
    from opentine.commands.dataset_curate import add_curate_verbs

    add_curate_verbs(verbs)  # 0.75: curated dataset versions
    from opentine.commands.dataset_contrib import add_contrib_verbs

    add_contrib_verbs(verbs)  # 0.75: contributor tooling for open run datasets
    from opentine.commands.dataset_lineage import add_lineage_verbs

    add_lineage_verbs(verbs)  # 0.92: taints, derivations, audits, contradiction probes
    from opentine.commands.dataset_awareness import add_awareness_verbs

    add_awareness_verbs(verbs)  # 0.93: awareness probes, reasoning-trace claims
    from opentine.commands.dataset_sft import add_sft_verbs

    add_sft_verbs(verbs)  # 0.94: SFT export with an exclusion proof


def _load_run(name: str, repo: str | None) -> tuple[Any, str]:
    from opentine.commands.common import _find_run, _runs_dir
    from opentine.graph import Run

    if repo:
        from opentine._git_link_runs import open_catalog

        catalog = open_catalog(repo, _runs_dir())
        try:
            run = catalog.load(name)
        except Exception as exc:  # noqa: BLE001 - any unreadable run is "not found"
            fail(f"no run {name!r} in {repo}: {exc}", NOT_FOUND)
        return run, catalog.canonical(run.id)
    path = _find_run(name)
    if path is None:
        fail(f"no run {name!r}", NOT_FOUND)
    run = Run.load(path)
    return run, run.id


def _add(args: argparse.Namespace) -> dict[str, Any]:
    from opentine._eval_dataset import read_jsonl, run_item, write_jsonl

    path = Path(args.dataset)
    items = read_jsonl(path) if path.exists() else []
    run, name = _load_run(args.from_run, args.repo)
    _refuse_withdrawn(args, name)
    item = run_item(run, name, item_id=args.item_id)
    if args.expected is not None:
        item["expected"] = args.expected
    if any(existing["id"] == item["id"] for existing in items):
        fail(f"{path} already holds an item {item['id']!r}; pass --id", USAGE)
    write_jsonl(path, [*items, item])
    return {"dataset": str(path), "item": item["id"], "run": name, "items": len(items) + 1}


def _refuse_withdrawn(args: argparse.Namespace, name: str) -> None:
    """0.75: a tombstoned run, or one with a verified withdrawal in --repo, is not added."""
    from opentine import _dataset_withdraw as wd

    if args.tombstones and wd.tombstoned(name, wd.read_tombstones(args.tombstones)):
        fail(f"run {name} is withdrawn (tombstoned in {args.tombstones})", USAGE)
    if args.repo:
        from opentine.repo import Repo

        rows = wd.withdrawals(Repo.open(Path(args.repo)))
        if any(r["run"] == name and r["state"] == "verified" for r in rows):
            fail(f"run {name} is withdrawn by its contributor", USAGE)


def _import(args: argparse.Namespace) -> dict[str, Any]:
    from opentine._eval_dataset import import_hf, read_jsonl, write_jsonl

    if args.format == "hf":
        items = import_hf(
            Path(args.source),
            split=args.split,
            id_field=args.id_field,
            input_field=args.input_field,
            expected_field=args.expected_field,
        )
    else:
        items = read_jsonl(Path(args.source))
    write_jsonl(Path(args.out), items)
    return {"out": str(args.out), "items": len(items)}


def _export(args: argparse.Namespace) -> dict[str, Any]:
    from opentine._eval_dataset import export_hf, read_jsonl, write_jsonl

    items = read_jsonl(Path(args.dataset))
    if args.format == "hf":
        export_hf(Path(args.out), items, split=args.split)
    else:
        write_jsonl(Path(args.out), items)
    return {"out": str(args.out), "format": args.format, "items": len(items)}


def _show(args: argparse.Namespace) -> dict[str, Any]:
    from opentine._eval_dataset import dataset_digest, read_jsonl

    items = read_jsonl(Path(args.dataset))
    scored = sum(1 for item in items if "output" in item)
    return {"dataset": str(args.dataset), "items": len(items), "with_output": scored,
            "digest": dataset_digest(items)}  # fmt: skip


def cmd_dataset(args: argparse.Namespace) -> None:
    from opentine._eval_dataset import DatasetError
    from opentine.commands.common import console
    from opentine.commands.json import emit

    verb = args.dataset_command
    from opentine.commands.holdout import VERBS, cmd_holdout

    if verb in VERBS:
        return cmd_holdout(args)
    if verb in CANARY_VERBS:
        cmd_canary(args)
        return
    from opentine.commands.dataset_contrib import VERBS as CONTRIB_VERBS
    from opentine.commands.dataset_contrib import cmd_contrib

    if verb in CONTRIB_VERBS:
        return cmd_contrib(args)
    from opentine.commands.dataset_curate import VERBS as CURATE_VERBS
    from opentine.commands.dataset_curate import cmd_curate

    if verb in CURATE_VERBS:
        return cmd_curate(args)
    from opentine.commands.dataset_lineage import VERBS as LINEAGE_VERBS
    from opentine.commands.dataset_lineage import cmd_lineage

    if verb in LINEAGE_VERBS:
        return cmd_lineage(args)
    from opentine.commands.dataset_awareness import VERBS as AWARENESS_VERBS
    from opentine.commands.dataset_awareness import cmd_awareness

    if verb in AWARENESS_VERBS:
        return cmd_awareness(args)
    from opentine.commands.dataset_sft import VERBS as SFT_VERBS
    from opentine.commands.dataset_sft import cmd_sft

    if verb in SFT_VERBS:
        return cmd_sft(args)
    handler = {"add": _add, "import": _import, "export": _export, "show": _show}[verb]
    try:
        row = handler(args)
    except (DatasetError, OSError, ValueError) as exc:
        fail(exc, ERROR, prefix=f"dataset {verb}: ", cause=exc)
    if args.json:
        emit({"command": f"dataset {verb}", **row})
        return
    console.print(json.dumps(row, indent=2, sort_keys=True), highlight=False, markup=False)


COMMANDS = {"dataset": cmd_dataset}

__all__ = ["COMMANDS", "add_dataset_parser", "cmd_dataset"]
