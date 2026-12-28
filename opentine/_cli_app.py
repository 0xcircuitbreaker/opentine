"""Everything a ``tine`` command needs; ``opentine.cli`` imports it once one runs."""

from __future__ import annotations

import argparse
from collections.abc import Callable

from opentine.cli import CONSOLE_COMMANDS
from opentine.commands.bisect import COMMANDS as BISECT_COMMANDS
from opentine.commands.common import (
    BRAND,
    BRAND_DIM,
    HARNESS_FACTORIES,
    RUNS_DIR,
    STEP_ICONS,
    _cost_str,
    _display_value,
    _find_run,
    _harness_from_args,
    _index_update,
    _resolve_step_ref,
    _run_context,
    _runs_dir,
    _step_label,
    console,
)
from opentine.commands.eval import COMMANDS as EVAL_COMMANDS
from opentine.commands.evidence import COMMANDS as EVIDENCE_COMMANDS
from opentine.commands.execute import cmd_cost, cmd_price, cmd_run, cmd_run_harness, cmd_show
from opentine.commands.export import cmd_export
from opentine.commands.fleet import COMMANDS as FLEET_COMMANDS
from opentine.commands.flow import cmd_diff, cmd_fork, cmd_resume
from opentine.commands.gitlink import COMMANDS as GITLINK_COMMANDS
from opentine.commands.groups import COMMANDS as GROUP_COMMANDS
from opentine.commands.harnesses import cmd_harnesses
from opentine.commands.help import COMMANDS as HELP_COMMANDS
from opentine.commands.hook import COMMANDS as HOOK_COMMANDS
from opentine.commands.import_cmd import cmd_import
from opentine.commands.listing import cmd_ls, cmd_reindex, cmd_search, cmd_tag
from opentine.commands.media import COMMANDS as MEDIA_COMMANDS
from opentine.commands.migrate import cmd_migrate
from opentine.commands.parser import _add_filter_args, _add_harness_args, _build_parser
from opentine.commands.plugin import COMMANDS as PLUGIN_COMMANDS
from opentine.commands.record import COMMANDS as RECORD_COMMANDS
from opentine.commands.render import (
    STATUS_COLORS,
    _budget_str,
    _entries_table,
    _has_filters,
    _print_diff_table,
    _print_run_tree,
    _query_from_ls_args,
)
from opentine.commands.replay import cmd_replay
from opentine.commands.rewind import COMMANDS as REWIND_COMMANDS
from opentine.commands.run_model import cmd_run_model
from opentine.commands.security import (
    _verify_signature_if_requested,
    cmd_keygen,
    cmd_sign,
    cmd_verify,
)
from opentine.commands.stats import cmd_stats
from opentine.commands.storage import STORAGE_COMMANDS
from opentine.commands.view import COMMANDS as VIEW_COMMANDS
from opentine.commands.who import COMMANDS as ACTION_COMMANDS
from opentine.pricing_cli import cmd_pricing
from opentine.remote.server import cmd_serve
from opentine.repo_cli import REPO_COMMANDS, cmd_repo

# Non-repository handlers (``.tine`` file readers, most verbs); disjoint from REPO_COMMANDS.
FILE_COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {
    "cost": cmd_cost,
    "diff": cmd_diff,
    "export": cmd_export,
    "fork": cmd_fork,
    "harnesses": cmd_harnesses,
    **STORAGE_COMMANDS,
    "import": cmd_import,
    "keygen": cmd_keygen,
    "ls": cmd_ls,
    "migrate": cmd_migrate,
    "price": cmd_price,
    "reindex": cmd_reindex,
    "replay": cmd_replay,
    "resume": cmd_resume,
    "run": cmd_run,
    "search": cmd_search,
    **CONSOLE_COMMANDS,
    "show": cmd_show,
    "sign": cmd_sign,
    "stats": cmd_stats,
    "tag": cmd_tag,
    "verify": cmd_verify,
    **ACTION_COMMANDS,
    **GITLINK_COMMANDS,
    **BISECT_COMMANDS,
    **MEDIA_COMMANDS,
    **RECORD_COMMANDS,
    **REWIND_COMMANDS,
    **VIEW_COMMANDS,
    **EVIDENCE_COMMANDS,
    **EVAL_COMMANDS,
    **HOOK_COMMANDS,
    **PLUGIN_COMMANDS,
    **FLEET_COMMANDS,
    **HELP_COMMANDS,
    **GROUP_COMMANDS,
}


#: The names ``opentine.cli`` answers for.
__all__ = [
    "BRAND",
    "BRAND_DIM",
    "FILE_COMMANDS",
    "HARNESS_FACTORIES",
    "REPO_COMMANDS",
    "RUNS_DIR",
    "STATUS_COLORS",
    "STEP_ICONS",
    "_add_filter_args",
    "_add_harness_args",
    "_budget_str",
    "_build_parser",
    "_cost_str",
    "_display_value",
    "_entries_table",
    "_find_run",
    "_harness_from_args",
    "_has_filters",
    "_index_update",
    "_print_diff_table",
    "_print_run_tree",
    "_query_from_ls_args",
    "_resolve_step_ref",
    "_run_context",
    "_runs_dir",
    "_step_label",
    "_verify_signature_if_requested",
    "cmd_cost",
    "cmd_diff",
    "cmd_export",
    "cmd_fork",
    "cmd_import",
    "cmd_keygen",
    "cmd_ls",
    "cmd_migrate",
    "cmd_price",
    "cmd_pricing",
    "cmd_reindex",
    "cmd_replay",
    "cmd_repo",
    "cmd_resume",
    "cmd_run",
    "cmd_run_harness",
    "cmd_run_model",
    "cmd_search",
    "cmd_serve",
    "cmd_show",
    "cmd_sign",
    "cmd_stats",
    "cmd_tag",
    "cmd_verify",
    "console",
]
