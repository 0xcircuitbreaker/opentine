"""Protected ref namespaces: ``promotions/*`` and ``tags/*`` (RSI-1).

A ``promotions/<name>`` ref is a release gate and a ``tags/<name>`` ref is an
immutable name for a run. Only ``tine promote`` (``Repo.promote``) and
``tine tag`` write them; every other ref writer -- ``reset``, ``rebase --ref``,
``put_run``/``fork``/``migrate_v2``/``Recorder`` with ``ref=``, imports, merges,
merge queues, ``tine undo`` and MCP forks -- refuses them with
``promote.protected-ref`` before any ref or reflog row is written. Replication
(clone, pull, fork-a-project copy, archive restore) copies refs verbatim and is
not a writer in this sense.
"""

from __future__ import annotations

from opentine.repository._refs import normalize_ref

PROTECTED_REF = "promote.protected-ref"
PROTECTED_PREFIXES = ("promotions/", "tags/")


def is_protected(name: str) -> bool:
    try:
        normalized = normalize_ref(name)
    except ValueError:
        normalized = name.removeprefix("refs/")
    return normalized.startswith(PROTECTED_PREFIXES)


def refuse_protected(name: str | None) -> None:
    """Raise ``ValueError`` (code ``promote.protected-ref``) for a protected ref."""
    if name and is_protected(name):
        raise ValueError(
            f"{PROTECTED_REF}: {name} is a protected ref; "
            "move promotions/* with `tine promote` and tags/* with `tine tag`"
        )
