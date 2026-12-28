"""Argv that hooks, MCP, plugins, IDEs, CI and scripts invoke (``aliases.PERMANENT_ARGV``)."""

from __future__ import annotations

# Argv that installed hooks, MCP, plugins, IDEs, CI and scripts invoke. Never
# removed and never warned about, even after 1.0 (proposal "Permanent argv").
# Each entry is a full argv that must parse; the must-resolve test checks it.
PERMANENT_ARGV: tuple[tuple[str, ...], ...] = (
    ("hook", "capture"),
    ("hook", "resume"),
    ("hook", "install"),
    ("import", "latest"),
    ("budget", "gate", "loop:opt", "--key", "k"),
    ("custody", "gate"),
    ("agent", "show", "a1"),
    ("code-graph",),
    ("cost", "r1"),
    ("fleet", "status"),
    ("fleet", "send", "t"),
    ("mcp", "serve"),
    ("mcp", "serve", "--repo", "r", "--allow-writes"),
    ("log",),
    ("log", "-f"),
    ("show", "r1"),
    ("stats",),
    ("verify", "r1"),
    ("verify", "r1", "--offline", "--json"),
    ("promote", "r1"),
    ("blame", "f.py"),
    ("blame", "f.py", "--lines", "--json"),
    ("why", "f.py:1", "--json"),
    ("eval", "ci", "--key", "k"),
    ("git", "install-hook"),
    ("ls",),
    ("--fips", "ls"),
    ("ingest", "serve", "--stream", "s", "--key", "k"),
    ("ingest", "verify", "s"),
    ("bom", "export", "r1", "--format", "cyclonedx"),
    ("export", "oms", "sign", "m", "--key", "k.pem"),
    ("record", "--save", "r.tine", "--", "python", "a.py"),
    (
        "incident",
        "record",
        "--id",
        "i1",
        "--discovered-at",
        "T",
        "--key",
        "k",
        "--severity",
        "high",
        "--category",
        "death",
        "--profile",
        "eu",
    ),
    ("keygen",),
    # The agent-hook gates as docs up to 0.94 told users to install them
    # (docs/MONITORS.md, docs/MODEL_ORGANISMS.md); canonical: `tine safety ... gate`.
    ("monitor", "gate", "--config", "monitor.toml", "--key", "monitor.key", "--repo", "."),
    ("organism", "gate", "--agent", "claude-code", "--repo", "."),
    # The argv the hooks `tine git install-hook` writes run (opentine/_git_*hook*.py,
    # opentine/_git_push_sync.py); tests/test_cli_alias_table.py greps the templates.
    ("git", "trailers", "msg.txt"),
    ("git", "trailers", "msg.txt", "message", "abc"),
    ("git", "share-line"),
    ("git", "push-runs", "origin", "url"),
    ("git", "push-runs", "--strict", "origin", "url"),
)

__all__ = ["PERMANENT_ARGV"]
