"""The ``tine-cli-*`` schemas tests/test_cli_files_json.py validates real documents of."""

from __future__ import annotations

DRIVEN_FILES = frozenset(f"tine-cli-{name}-1" for name in (
    "actions-sign", "branch", "config", "cost-export", "tag",
    "archive", "bundle", "compress", "enable", "evidence", "export", "export-html",
    "git-push-runs", "hook", "keygen", "media", "migrate", "pack", "plugins-export", "reindex",
    "remote-login", "serve-admin", "serve-check-vsas", "timestamp", "trust-policy",
    "verify-report-token",
))  # fmt: skip
