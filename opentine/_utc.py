"""The one wall clock, and the one spelling of a record time: ``2026-01-02T03:04:05Z``.

A command that takes ``--at`` or ``--now`` passes it down, and :func:`now` is what it
uses without one. No variable moves that clock. ``SOURCE_DATE_EPOCH`` pins only what
is built to be reproducible: :func:`build_time` (v4 upgrades and artifact
provenance). ``_pyz_build`` reads the variable itself, because
``scripts/build_verifier.py`` loads that file without the package.
"""

from __future__ import annotations

import os
import time
from datetime import UTC, datetime

FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def now() -> str:
    """The current time as ``YYYY-MM-DDTHH:MM:SSZ``."""
    return rfc3339_utc()


def now_ms() -> int:
    """The current time in milliseconds since the epoch."""
    return time.time_ns() // 1_000_000


def build_time() -> str:
    """:func:`now`, or ``SOURCE_DATE_EPOCH`` when set, for output that can be reproduced."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    return rfc3339_utc(int(epoch) if epoch.isdigit() else None)


def rfc3339_utc(seconds: float | None = None) -> str:
    """*seconds* since the epoch (now when ``None``) as ``YYYY-MM-DDTHH:MM:SSZ``."""
    when = datetime.fromtimestamp(time.time() if seconds is None else seconds, UTC)
    return when.strftime(FORMAT)


def rfc3339_ms(ms: int) -> str:
    """*ms* since the epoch as ``YYYY-MM-DDTHH:MM:SSZ``."""
    return rfc3339_utc(ms / 1000)


def parse_ms(text: str) -> int:
    """Milliseconds since the epoch for ``YYYY-MM-DDTHH:MM:SSZ``, or ``ValueError``."""
    when = datetime.strptime(text, "%Y-%m-%dT%H:%M:%S%z")
    if when.tzinfo is None:  # Python 3.15 lets ``%z`` match nothing, which would be local time
        raise ValueError(f"{text!r} has no UTC offset")
    return int(when.timestamp() * 1000)


__all__ = ["FORMAT", "build_time", "now", "now_ms", "parse_ms", "rfc3339_ms", "rfc3339_utc"]
