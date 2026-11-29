"""Shared set-up for the 0.96 incident and report-sample tests.

Repositories pin ``policy`` (POLICY), ``optimizer`` (OPT) and the other 0.91
roles through the owner-signed trust bundle of :mod:`tests.stop_helpers`.
Every time is passed with ``--at``: nothing reads the wall clock.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from opentine import cli
from tests.stop_helpers import OPT, OTHER, POLICY, make_repo, write_key

__all__ = ["OPT", "OTHER", "POLICY", "keys", "make_repo", "tine"]


def keys(tmp_path: Path) -> dict[str, str]:
    """Key files for the policy, optimizer and an unpinned key."""
    out = {}
    for name, seed in (("policy", POLICY), ("opt", OPT), ("other", OTHER)):
        out[name] = str(write_key(tmp_path / f"{name}.key", seed))
    return out


def tine(monkeypatch, capsys, *argv: str) -> tuple[int, dict]:
    """Run ``tine ARGV --json``; the exit code and the parsed JSON document."""
    monkeypatch.setattr(sys, "argv", ["tine", *argv, "--json"])
    code = 0
    try:
        cli.main()
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    out = capsys.readouterr().out.strip()
    return code, json.loads(out) if out else {}
