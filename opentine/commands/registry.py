"""Which ``tine`` verbs ``tine --help`` shows (porcelain, then groups); the rest is advanced.

0.16 "Simplify" narrowed the everyday surface to a dozen verbs; the group
spellings reach the old verbs' handlers (pinned by tests/cli_compat_table.py),
and the deprecated old spellings were removed in 0.99.16 (``removed.REMOVED``).
The ``repo``, ``share``, ``trust`` and ``agent`` groups stand in for the verbs
they contain (see ``GROUPS``).
"""

from __future__ import annotations

# CLI layout batch 5 (0.99.10): ``tine --help`` lists the porcelain first (proposal
# §1), then the groups, then the other top-level commands outside the porcelain.
PORCELAIN: tuple[str, ...] = (
    "init", "run", "record", "import", "log", "show", "diff", "search", "query", "fork",
    "resume", "replay", "rewind", "merge", "undo", "push", "pull", "fetch", "clone",
    "remote", "verify", "sign", "keygen", "blame", "cost", "eval", "project", "lineage",
    "enable", "disable", "doctor", "open", "help",
)  # fmt: skip
HELP_GROUPS: tuple[str, ...] = (
    "repo", "share", "trust", "key", "agent", "study", "safety", "export", "hub", "feed",
    "plugins", "pricing", "git",
)  # fmt: skip
OTHER_TOP: tuple[str, ...] = (
    "ls", "hook", "code-graph", "stats", "promote", "fleet", "budget", "custody",
    "dataset", "policy", "stop", "fan-out", "mcp",
)  # fmt: skip

VISIBLE_COMMANDS: frozenset[str] = frozenset((*PORCELAIN, *HELP_GROUPS, *OTHER_TOP))

# Low-level verbs that are hidden members of ``tine repo``: they parse and keep their
# own schemas, but only ``tine help --all`` lists them (not folded, not deprecated).
PLUMBING: tuple[str, ...] = ("show", "diff", "fork", "resume", "search", "log", "verify")
HIDDEN: frozenset[tuple[str, ...]] = frozenset(("repo", v) for v in PLUMBING)

# Noun groups: ``tine GROUP WORDS... REST`` is re-parsed as ``tine VERB... REST`` (see
# opentine/commands/groups.py), so both spellings reach one handler with one Namespace.
# Keys are the words after GROUP; values are the argv prefix they stand for.
STUDY = ("experiment", "reproduce", "uplift", "elicit", "trends", "sabotage")
SAFETY = (
    "case", "threshold", "tripwire", "organism", "oversight", "containment", "integrity",
    "interp", "monitor", "incident", "compliance", "audit-kit",
)  # fmt: skip

GROUPS: dict[str, tuple[str, dict[tuple[str, ...], tuple[str, ...]]]] = {
    "repo": (
        "Set up, maintain and integrate a v3 repository",
        {
            **{(v,): (v,) for v in ("init", "config", "worktree", "branch", "reset")},
            **{(v,): (v,) for v in ("reflog", "archive", "pack", "migrate", "serve")},
            # CLI layout batch 3 (0.99.10): demoted git verbs and low-level repo nouns.
            **{(v,): (v,) for v in ("tag", "cherry-pick", "hold", "object", "context")},
            **{("op", v): ("op", v) for v in ("log", "verify")},
            **{(v,): (f"repo-{v}",) for v in PLUMBING},  # batch 5: hidden plumbing
            ("op", "watch"): ("watch",),
            **{("storage", v): (v,) for v in ("purge", "retention")},
            **{("storage", v): (v,) for v in ("du", "gc", "repack", "prune", "compress")},
            ("storage", "fsck"): ("fsck",),
            ("storage", "reindex"): ("reindex",),
            **{
                ("integrate", v): (v,)
                for v in ("hook", "enable", "disable", "plugin", "harnesses", "git")
            },
        },
    ),
    "share": (
        "Push, fetch, clone and bundle runs to share them",
        {
            **{(v,): (v,) for v in ("push", "fetch", "pull", "clone", "remote", "bundle")},
            ("archive",): ("archive",),
            # CLI layout batch 1: ``tine share link ACTION`` (``share create`` removed 0.99.16).
            **{("link", v): ("share-link", v) for v in ("create", "revoke", "list")},
            **{(v,): (v,) for v in ("publish", "tenant")},  # CLI layout batch 3
        },
    ),
    "trust": (
        "Sign, attest, timestamp, witness and verify what was recorded "
        "(`trust policy` = signature trust policy; `tine policy` = admission policy file)",
        {
            **{(v,): (v,) for v in ("sign", "attest", "promote")},
            ("verify-tag",): ("verify-tag",),
            # CLI layout batch 3 (0.99.10); top-level `custody` stays permanent (gate hook).
            **{(v,): (v,) for v in ("timestamp", "witness", "scitt", "keyless", "custody")},
            **{(v,): (v,) for v in ("verify-report", "provenance", "proxy")},
        },
    ),
    # Extends the existing ``agent`` verb: its own id/show/trust/keys are untouched.
    "agent": (
        "Agent identities: refs, lineage, signing keys. `agent keys`/`agent trust` are one "
        "agent's keys and trust; `tine key`/`tine trust` are repository-wide; `agent audit` "
        "checks agent actions against a policy (not `audit-kit`)",
        {(v,): (v,) for v in ("who", "actions", "touched", "blame", "audit", "experts", "why")},
    ),
    # 0.85: one canonical noun each for keys, plugins and pricing.
    "key": ("Signing keys: generate, encrypt, show, rotate, revoke, delegate, lint",
            {("lint",): ("keys", "lint"), ("generate",): ("keygen",)}),
    "plugins": ("Plugins: list, check, allow, export", {("export",): ("plugin", "export")}),
    "pricing": ("Pricing catalog and post-hoc repricing", {("reprice",): ("price",)}),
    # CLI layout batch 2 (0.99.10): the one hub command also reads the feed hub.
    "hub": ("Opt-in hub listings, federated verdicts and their exports",
            {("verdicts",): ("feed", "hub"), ("delist-verdict",): ("feed", "report"),
             ("export",): ("feed", "export")}),
    # CLI layout batch 4 (0.99.10): eval, study and safety (proposal §5).
    "eval": ("Evals: run, verify, compare, ci, score, judge, label, inspect, auditor",
             {("score",): ("evaluate",),
              **{(v,): (v,) for v in ("judge", "label", "inspect", "auditor")}}),
    "study": ("Experiments and studies: experiment, reproduce, uplift, elicit, trends, sabotage",
              {(v,): (v,) for v in STUDY}),
    "safety": ("Safety cases, thresholds, tripwires, organisms, oversight, containment, "
               "integrity, interpretability, monitors, incidents, compliance, audit kits",
               {(v,): (v,) for v in SAFETY}),
}  # fmt: skip

# ``tine export WORD ...`` -> old argv prefix (CLI layout batch 4); a file so named
# keeps its old meaning (``tine export RUN``). ``bom export`` stays permanent.
EXPORT_WORDS: dict[tuple[str, ...], tuple[str, ...]] = {
    ("bom",): ("bom", "export"), ("evidence",): ("evidence", "export"), ("html",): ("view",),
}  # fmt: skip

# Every kind of export with a parser of its own: ``tine export KIND ...`` -> argv prefix,
# with the summary ``tine export --help`` lists. Any other export is a ``--format``.
EXPORT_KINDS: dict[str, tuple[tuple[str, ...], str]] = {
    "bom": (EXPORT_WORDS[("bom",)], "CycloneDX or SPDX AI bill of materials"),
    "eee": (("exports", "eee"), "Every Eval Ever results, each linked to its eval"),
    "evidence": (EXPORT_WORDS[("evidence",)], "A portable evidence folder of verified runs"),
    "hf-eval-results": (("exports", "hf-eval-results"), "Eval results for a model hub"),
    "html": (EXPORT_WORDS[("html",)], "A run as one self-contained HTML page"),
    "inspect": (("inspect", "export"), "Imported runs back as an Inspect AI log"),
    "oms": (("oms",), "OpenSSF Model Signing bundles: sign, verify"),
    "slsa": (("exports", "slsa"), "SLSA provenance v1 for a run or a lineage variant"),
    "svr": (("exports", "svr"), "in-toto SVR from a signed promotion decision"),
    "test-result": (("exports", "test-result"), "in-toto test-result from an eval folder"),
    "upstream": (("exports", "upstream"), "Pin a grader, harness or scorer with its provenance"),
}

# Groups that are also a pre-0.16 verb: the words are added to that verb's parser.
EXTENDED: frozenset[str] = frozenset({"agent", "key", "plugins", "pricing", "hub", "eval"})

# A flag that swaps the target verb and renames itself: ``tine fork RUN --onto M`` is
# parsed by the internal ``rebase`` parser as ``--onto-model M`` (CLI layout batch 3).
FLAG_VERBS: dict[str, tuple[str, tuple[str, ...], str]] = {
    "fork": ("--onto", ("rebase",), "--onto-model"),
}

# A flag that swaps the target verb: ``tine repo migrate --to-v3 X`` -> ``migrate-v3 X``.
SWITCHES: dict[tuple[str, ...], dict[str, tuple[str, ...]]] = {
    ("repo", "migrate"): {"--to-v3": ("migrate-v3",)},
}

# Summaries for the intermediate group words in ``tine repo --help`` (and some leaves).
NODES: dict[tuple[str, ...], str] = {
    ("repo", "storage"): "Disk usage, gc, repack, prune, compress, fsck, reindex",
    ("repo", "integrate"): "Agent-CLI hooks, plugins, harnesses and git links",
    ("repo", "op"): "Operation log: log, verify, watch",
    # Leaf words whose verb's own summary would not describe them.
    ("hub", "verdicts"): "The index of listed feeds' federated verdicts",
    ("hub", "delist-verdict"): "Delist a federated verdict from this node's index",
    ("hub", "export"): "Federated verdicts as HF/EEE rows",
}


def advanced(all_commands) -> list[str]:
    """Every typable verb ``tine --help`` does not list, sorted (not removed ones)."""
    from opentine.commands.removed import INTERNAL

    return sorted(set(all_commands) - VISIBLE_COMMANDS - INTERNAL)


__all__ = [
    "EXPORT_KINDS",
    "EXPORT_WORDS",
    "EXTENDED",
    "FLAG_VERBS",
    "GROUPS",
    "HELP_GROUPS",
    "HIDDEN",
    "NODES",
    "OTHER_TOP",
    "PLUMBING",
    "PORCELAIN",
    "SAFETY",
    "STUDY",
    "SWITCHES",
    "VISIBLE_COMMANDS",
    "advanced",
]
