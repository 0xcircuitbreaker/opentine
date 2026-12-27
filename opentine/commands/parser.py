"""Argument parser construction kept independent from command implementations."""

from __future__ import annotations

import argparse

from opentine._format_v4 import add_writer_args
from opentine._replay_fidelity import LABELS as FIDELITY_LABELS
from opentine._repo_cli_parser import add_repo_parsers
from opentine._version import __version__
from opentine.commands.bisect import add_bisect_parser
from opentine.commands.cost_export import add_cost_export_arguments
from opentine.commands.eval import add_eval_parsers
from opentine.commands.export import add_export_parser
from opentine.commands.fleet import add_fleet_parser
from opentine.commands.gitlink import add_gitlink_parsers
from opentine.commands.globals import add_global_flags
from opentine.commands.harnesses import _add_harness_args, add_harnesses_parser
from opentine.commands.help import finish_parser
from opentine.commands.hook import add_hook_parser
from opentine.commands.import_cmd import add_import_parser
from opentine.commands.json_agent import add_json
from opentine.commands.json_flow import STATS_SCOPE_NOTE
from opentine.commands.keygen import add_keygen_parser
from opentine.commands.media import add_media_parser
from opentine.commands.migrate_v4 import add_migrate_parser
from opentine.commands.parser_args import _add_filter_args, add_sign_parser, add_verify_parser
from opentine.commands.plugin import add_plugin_parser
from opentine.commands.record import add_record_parser
from opentine.commands.run_model import add_model_args
from opentine.commands.stats import GROUP_BY_CHOICES
from opentine.commands.storage import add_storage_parsers
from opentine.commands.tine_parser import TineParser
from opentine.commands.unify import add_unify_args
from opentine.commands.verify_offline import add_verify_args
from opentine.commands.who import add_actions_parsers
from opentine.pricing_cli import add_pricing_parser
from opentine.remote.server import add_serve_parser


def _build_parser() -> argparse.ArgumentParser:
    parser = TineParser(prog="tine", description="opentine — git for agent runs")
    parser.add_argument("-V", "--version", action="version", version=f"opentine {__version__}",
                        help="Print the version and exit")  # fmt: skip
    add_global_flags(parser)  # --no-compress, --fips
    add_writer_args(parser)  # 0.42: v5 by default (SPEC Part 10)
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("run", help="Execute a script, a harness, or a bundled model")
    run.add_argument("script", nargs="?",
                     help="A Python script to run (or use --harness or --model)")  # fmt: skip
    _add_harness_args(run)
    # The third run mode: a bundled adapter called directly, exclusive with the others.
    add_model_args(run)
    # --save works in both modes; the autosave trio checkpoints a run in flight
    # and so needs --harness. Script mode refuses them rather than ignoring them.
    run.add_argument(
        "--save", metavar="PATH", help="Write the run here instead of .tine_runs/<id>.tine"
    )
    # As everywhere: replace what is at --save; without it the second run refuses.
    run.add_argument("--force", action="store_true", help="Replace an existing --save destination")
    run.add_argument("--autosave", metavar="PATH", help="Checkpoint path (--harness runs only)")
    run.add_argument(
        "--autosave-interval",
        type=int,
        default=0,
        metavar="N",
        help="Checkpoint every N steps (--harness runs only)",
    )
    run.add_argument(
        "--autosave-seconds",
        type=float,
        default=0.0,
        metavar="T",
        help="Checkpoint every T seconds (--harness runs only)",
    )

    show = sub.add_parser("show", help="Pretty-print a run tree; --cost or --price for its cost")
    show.add_argument("run_id", help="A .tine file, a run id, or a v3 ref or oid")

    verify = add_verify_parser(sub)
    add_sign_parser(sub)
    add_keygen_parser(sub)

    add_migrate_parser(sub)

    listing = sub.add_parser("ls", help="List recent legacy runs")
    _add_filter_args(listing)
    listing.add_argument("--limit", type=int, default=20,
                         help="Show at most this many runs (default 20)")  # fmt: skip

    search = sub.add_parser("search", help="Search legacy runs")
    search.add_argument("query", nargs="*",
                        help="Words and tag:, model:, status:, cost: predicates")  # fmt: skip

    stats = sub.add_parser(
        "stats",
        help=f"Aggregate legacy runs — {STATS_SCOPE_NOTE}",
        description=f"Aggregate runs across the file index — {STATS_SCOPE_NOTE}",
    )
    _add_filter_args(stats)
    stats.add_argument("--group-by", choices=GROUP_BY_CHOICES, default=None,
                       help="One row per value of this field")  # fmt: skip
    stats.add_argument(
        "--deep",
        action="store_true",
        help="Load each matched run for tokens and duration, which the index does not store",
    )
    stats.add_argument("--limit", type=int, default=20, help="Max groups to show; 0 for all")
    stats.add_argument("--repo", help="Aggregate this v3 repository (default: one in the cwd)")
    stats.add_argument("--ai-share", action="store_true", help="Share of git lines agents wrote")
    stats.add_argument("--rev", help="With --ai-share: the revision to count (default: HEAD)")

    tag = sub.add_parser("tag", help="Tag a v3 run (tags/NAME), or edit a legacy run's labels")
    tag.add_argument("run_id", nargs="?", metavar="NAME_OR_RUN",
                     help="The tag to create, or the legacy run whose labels to edit")  # fmt: skip
    tag.add_argument("--add", action="append", default=[],
                     help="Add this label to a legacy run (repeatable)")  # fmt: skip
    tag.add_argument("--remove", action="append", default=[],
                     help="Remove this label from a legacy run (repeatable)")  # fmt: skip
    tag.add_argument("--list", action="store_true", help="List tags, or a legacy run's labels")

    reindex = sub.add_parser("reindex", help="Rebuild the legacy run index")
    add_json(reindex, "the index path and run counts (tine-cli-reindex-1)")
    cost = sub.add_parser("cost", help="Show cost and budget state")
    cost.add_argument("run_id", help="A .tine file, or an id under .tine_runs")
    add_cost_export_arguments(cost)

    # The other half of the cost story, and deliberately a separate verb: `cost`
    # sums the price each step RECORDED at capture, `price` recomputes it from
    # the catalog, so an imported or uncosted run is priced at all and any run
    # can be re-priced under a corrected or past catalog. Read-only, both ways.
    price = sub.add_parser(
        "price",
        help="Re-price a run from the pricing catalog (tine cost sums recorded cost)",
        description=(
            "Recompute a run's cost post-hoc from its recorded (provider, model, usage) "
            "against the pricing catalog, and report it without writing anything. "
            "Distinct from `tine cost`, which sums the cost recorded at capture: this "
            "prices imported and uncosted runs too, and a step no rate card covers is "
            "reported unknown rather than as free."
        ),
    )
    price.add_argument("run_id", help="A .tine file, or an id under .tine_runs")
    price.add_argument(
        "--at",
        metavar="DATE",
        default=None,
        help="Price against the catalog effective on this ISO date (default: today)",
    )

    fork = sub.add_parser("fork", help="Fork a legacy run")
    fork.add_argument("run_id", help="The run to fork: a .tine file, a run id, or a v3 ref")
    fork.add_argument("--from-step", required=True, help="The last step to keep: its id or index")
    fork.add_argument("--save", help="Write the fork here instead of .tine_runs/<id>.tine")
    fork.add_argument("--force", action="store_true", help="Replace an existing --save destination")
    _add_harness_args(fork)

    replay = sub.add_parser("replay", help="Replay a run")
    replay.add_argument("run_id", help="A .tine file, or an id under .tine_runs")
    replay.add_argument("--from-step", help="Reuse history up to this step (id or index)")
    replay.add_argument("--mode", choices=("cache", "rerun"), default="cache",
        help="cache (default) reuses recorded steps; rerun re-executes with --harness")  # fmt: skip
    replay.add_argument("--inspect", action="store_true",
                        help="List the recorded steps; replay nothing")  # fmt: skip
    replay.add_argument("--dry-run", action="store_true", help="Same as --inspect")
    replay.add_argument("--save", help="Write the replayed run here")
    replay.add_argument("--force", action="store_true",
                        help="Replace an existing --save destination")  # fmt: skip
    replay.add_argument("--compare", action="store_true",
        help="With --harness: show how the replay differs from the run")  # fmt: skip
    replay.add_argument(
        "--verify",
        action="store_true",
        help="Check the replay reproduces the run: exit 0 reproduced, 1 drift",
    )
    replay.add_argument(
        "--ignore-cost-drift",
        action="store_true",
        help="With --verify, let cost/usage/billing drift alone still pass",
    )
    replay.add_argument("--min-fidelity", choices=FIDELITY_LABELS, help="With --verify, fail below")
    _add_harness_args(replay, replay=True)

    diff = sub.add_parser("diff", help="Diff two legacy runs")
    diff.add_argument("run_a", help="The first run")
    diff.add_argument("run_b", help="The run to compare it with")
    # Same flag, same meaning as `repo-diff --exit-code`: one habit for both formats.
    diff.add_argument(
        "--exit-code",
        action="store_true",
        help="Exit 1 when the runs differ and 0 when they are identical, like git diff",
    )
    resume = sub.add_parser("resume", help="Resume a paused run")
    resume.add_argument("run_id", help="The run to resume: a .tine file, or an id")

    importer = add_import_parser(sub)
    add_export_parser(sub)
    add_verify_args(verify)

    # --json is purely additive (not on `export`, whose output is the document itself).
    # `replay` only via --verify (its output is its artifact); `tag` only lists (cmd_tag).
    readable = (show, verify, listing, search, stats, cost, price, replay, diff, importer, tag,
                fork, resume)  # fmt: skip
    for command in readable:
        command.add_argument(
            "--json", action="store_true", help="Emit a machine-readable JSON object instead"
        )

    add_pricing_parser(sub)
    add_serve_parser(sub)
    add_harnesses_parser(sub)
    add_storage_parsers(sub)
    add_actions_parsers(sub)
    add_gitlink_parsers(sub)
    add_bisect_parser(sub)
    add_eval_parsers(sub)  # 0.45: tine eval, tine dataset
    add_media_parser(sub)
    add_record_parser(sub)
    add_hook_parser(sub)
    add_plugin_parser(sub)
    add_fleet_parser(sub)
    add_repo_parsers(sub)
    add_unify_args(sub)
    return finish_parser(parser)


__all__ = ["_add_filter_args", "_add_harness_args", "_build_parser"]
