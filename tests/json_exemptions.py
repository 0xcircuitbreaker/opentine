"""Leaf commands still on the fallback ``--json`` wrapper (CLI-5, RSI-7; 0.99.12).

``tests/test_cli_json_coverage.py`` walks the parser: every real leaf must write
its own ``--json`` object or be listed here. The list may only shrink -- a leaf
that gains its own ``--json`` must be removed, and a new leaf may not be added.
``SERVERS`` stay exempt for good (they run until stopped; there is no result).
"""

SERVERS = frozenset({
    "ingest serve",
    "mcp-proxy",
    "ui",
    "view",
    "witness serve",
})  # fmt: skip

#: To be given their own object in 0.99.16 (CLI-5).
PENDING = frozenset({
    "archive create",
    "archive restore",
    "budget gate",
    "bundle create",
    "bundle fetch",
    "bundle import",
    "bundle push",
    "bundle unbundle",
    "bundle verify",
    "compress",
    "custody gate",
    "disable",
    "enable",
    "evidence export",
    "evidence report",
    "export",
    "git push-runs",
    "hook",
    "keygen",
    "media image",
    "media speech",
    "media transcribe",
    "migrate",
    "monitor gate",
    "organism gate",
    "pack",
    "plugin",
    "reindex",
    "remote login",
    "serve associations",
    "serve delete-objects",
    "serve delete-ref",
    "serve purge",
    "serve refs",
    "serve reseal",
    "timestamp attach",
    "timestamp data",
    "trust policy default",
    "trust policy rm",
    "trust policy set",
    "verify-report attach",
    "verify-report data",
})  # fmt: skip

EXEMPT = SERVERS | PENDING
