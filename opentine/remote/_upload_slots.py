"""Which tenant gets a pending-upload slot when they are all taken.

Every tenant shares ``max_pending`` slots. When none is free, a tenant takes one from the
tenant that holds the most, if that still leaves the other with no fewer than it has
itself: the upload that has been idle longest ends, and its client has to start it again.
Many tenants holding a few uploads each therefore never keep another from uploading.
"""

from __future__ import annotations

from collections.abc import Container
from pathlib import Path


def _touched(metadata: Path) -> float:
    times = []
    for path in (metadata, metadata.with_suffix(".part")):
        try:
            times.append(path.stat().st_mtime)
        except FileNotFoundError:
            pass
    return max(times, default=0.0)


def claim_slot(
    root: Path, tenant: str, total: int, per_tenant: int, active: Container[str]
) -> None:
    """Make room for one more upload of *tenant*, or raise ``ValueError``.

    *active* names the uploads (``tenant/id``) a request is using: they never end. The
    caller holds the registry's guard, so none becomes active meanwhile.
    """
    held: dict[str, list[Path]] = {}
    for metadata in root.glob("*/*.json"):
        held.setdefault(metadata.parent.name, []).append(metadata)
    mine = len(held.get(tenant, ()))
    if mine >= per_tenant:
        raise ValueError("tenant has too many pending uploads")
    if sum(map(len, held.values())) < total:
        return
    for name in sorted(held, key=lambda name: (-len(held[name]), name)):
        if len(held[name]) < mine + 2:
            break
        idle = [path for path in held[name] if f"{name}/{path.stem}" not in active]
        if idle:
            oldest = min(idle, key=lambda path: (_touched(path), path.name))
            oldest.unlink(missing_ok=True)
            oldest.with_suffix(".part").unlink(missing_ok=True)
            return
    raise ValueError("too many pending uploads")


__all__ = ["claim_slot"]
