"""Protected ref namespaces: ``promotions/*`` and ``tags/*`` (RSI-1).

A ``promotions/<name>`` ref is a release gate and a ``tags/<name>`` ref is an
immutable name for a run. Only ``tine promote`` (``Repo.promote``) and
``tine tag`` write them; every other ref writer -- ``reset``, ``rebase --ref``,
``put_run``/``fork``/``migrate_v2``/``Recorder`` with ``ref=``, imports, merges,
merge queues, ``tine undo`` and MCP forks -- refuses them with
``promote.protected-ref`` before any ref or reflog row is written. Replication
(clone, pull, fork-a-project copy, archive restore) copies refs verbatim and is
not a writer in this sense.

The repository's promotion floor (``.tine/promotion.toml``, RSI-3) holds for
every ``promotions/*`` move through ``Repo.update_ref`` and ``Repo.update_refs``
too, not only ``Repo.promote`` (:func:`floor_check`).
"""

from __future__ import annotations

from typing import Any

from opentine.repository._refs import normalize_ref

PROTECTED_REF = "promote.protected-ref"
PROTECTED_PREFIXES = ("promotions/", "tags/")


def is_protected(name: str) -> bool:
    try:
        normalized = normalize_ref(name)
    except ValueError:
        normalized = name.removeprefix("refs/")
    return normalized.startswith(PROTECTED_PREFIXES)


def floor_check(repo: Any, moves: list[tuple[str, str]]) -> None:
    """Raise ``ValueError`` unless every ``promotions/*`` move in *moves* meets the floor."""
    from opentine._promotion_require import ref_check

    for name, oid in moves:
        if name.startswith("promotions/"):
            ref_check(repo, oid)


def refuse_protected(name: str | None) -> None:
    """Raise ``ValueError`` (code ``promote.protected-ref``) for a protected ref."""
    if name and is_protected(name):
        raise ValueError(
            f"{PROTECTED_REF}: {name} is a protected ref; "
            "move promotions/* with `tine promote` and tags/* with `tine tag`"
        )
