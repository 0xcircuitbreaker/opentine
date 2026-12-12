"""Which ``tine`` verbs ``tine --help`` shows (porcelain, then groups); the rest is advanced.

0.16 "Simplify" narrows the everyday surface to a dozen verbs without moving or
renaming any command: every verb stays parseable and reaches the same handler
(pinned by tests/cli_compat_table.py). The ``repo``, ``share``, ``trust`` and
``agent`` groups stand in for the verbs they contain (see ``GROUPS``).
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
    "dataset", "policy", "stop", "fan-out",
)  # fmt: skip

VISIBLE_COMMANDS: frozenset[str] = frozenset((*PORCELAIN, *HELP_GROUPS, *OTHER_TOP))

# Low-level verbs that are hidden members of ``tine repo``: they parse and keep their
# own schemas, but only ``tine help --all`` lists them (not folded, not deprecated).
PLUMBING: tuple[str, ...] = ("show", "diff", "fork", "resume", "search", "log", "verify")
HIDDEN: frozenset[tuple[str, ...]] = frozenset(("repo", v) for v in PLUMBING)

# Old spelling -> new argv prefix. Empty until a later phase renames something.
ALIASES: dict[str, tuple[str, ...]] = {}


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
            # 0.46: share links on a remote (caps.share), ``tine share-link ACTION``.
            **{(v,): ("share-link", v) for v in ("create", "revoke", "list")},
            # CLI layout batch 1: ``tine share link ACTION`` is the canonical spelling.
            **{("link", v): ("share-link", v) for v in ("create", "revoke", "list")},
            **{(v,): (v,) for v in ("publish", "tenant")},  # CLI layout batch 3
        },
    ),
    "trust": (
        "Sign, attest, timestamp, witness and verify what was recorded "
        "(`trust policy` = signature trust policy; `tine policy` = admission policy file)",
        {
            **{(v,): (v,) for v in ("sign", "keygen", "attest", "evaluate", "promote")},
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

# Groups that are also a pre-0.16 verb: the words are added to that verb's parser.
EXTENDED: frozenset[str] = frozenset({"agent", "key", "plugins", "pricing", "hub", "eval"})

# A flag that swaps the target verb and renames itself: ``tine fork RUN --onto M`` is
# ``tine rebase RUN --onto-model M`` (CLI layout batch 3; same parser, same handler).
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

# Old top-level verb -> its new spelling. A verb listed here prints a one-line
# stderr notice when spelled the old way (OPENTINE_NO_DEPRECATION=1 silences it).
# Empty in 0.16; 0.85 names the canonical noun for keys, plugins and pricing (the
# old spellings keep working, docs/DEPRECATION.md has the removal versions).
DEPRECATED: dict[str, str] = {
    "keys": "tine key lint",
    "plugin": "tine plugins export",
    "price": "tine pricing reprice",
}


def advanced(all_commands) -> list[str]:
    """Every parseable verb ``tine --help`` does not list, sorted."""
    return sorted(set(all_commands) - VISIBLE_COMMANDS)


__all__ = [
    "ALIASES",
    "DEPRECATED",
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
