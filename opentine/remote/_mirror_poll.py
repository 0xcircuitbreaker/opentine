"""The poll thread of ``tine serve --mirror``: every linked mirror, whatever one of them holds."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from opentine.remote import _mirror_store as store

LOG = logging.getLogger("opentine.mirror")


def _synced_at(root: Path, tenant: str) -> float:
    """When *tenant*'s mirror was last synced; 0 when never, or when its state is unreadable."""
    try:
        state = store.state_of(root, tenant)
        return store._epoch(state["synced_at"]) if state else 0.0
    except (KeyError, TypeError, ValueError, OSError):
        return 0.0


def due(root: Path, cfg: dict[str, Any], now: float) -> list[str]:
    """Tenants last synced ``poll_seconds`` or more before *now*, longest ago first."""
    links = (Path(root) / ".mirrors").glob("*/link.json")
    last = sorted((_synced_at(root, link.parent.name), link.parent.name) for link in links)
    return [tenant for at, tenant in last if now - at >= cfg["poll_seconds"]]


def poll(
    root: Path,
    cfg: dict[str, Any],
    now: float | None = None,
    cap: Callable[[str], int | None] | None = None,
) -> list[str]:
    """Sync every due mirror once; one that fails never keeps the others from their turn.

    *cap* gives a tenant's own size limit (``mirror_bytes``), as for a requested sync.
    """
    now = time.time() if now is None else now
    synced = []
    for tenant in due(root, cfg, now):
        try:
            store.sync(root, tenant, cfg, force=True, now=now,
                       max_bytes=cap(tenant) if cap is not None else None)  # fmt: skip
            synced.append(tenant)
        except (LookupError, store.TooSoon):
            continue
        except Exception:  # noqa: BLE001 - one tenant's upstream never stops the rest
            LOG.warning("the mirror of %s could not be synced", tenant, exc_info=True)
    return synced


def run(root: Path, cfg: dict[str, Any], stop: threading.Event,
        cap: Callable[[str], int | None]) -> None:  # fmt: skip
    """Poll every ``poll_seconds`` until *stop* is set."""
    while not stop.wait(cfg["poll_seconds"]):
        try:
            poll(root, cfg, cap=cap)
        except Exception:  # noqa: BLE001 - the thread outlives whatever a round meets
            LOG.warning("a mirror poll failed", exc_info=True)


__all__ = ["due", "poll", "run"]
