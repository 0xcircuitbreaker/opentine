"""``tine lineage import --from NAME ARCHIVE``: an optimizer's program DB as lineage (0.98).

Every program in the checkpoint (:mod:`opentine._evolve_adapters`) becomes a
signed variant record (:mod:`opentine._lineage`) whose ``code_tree`` is its code
digest and whose ``config`` is the digest of its program metadata (parents,
generation, island, scores), with its parent programs as parent variants. Each
generation becomes one selection record (:mod:`opentine._lineage_selection`)
listing every program of the generation, accepted and rejected with the
framework's reason, so the candidate count is the DB's.

When a trusted checkpoint snapshot (:mod:`opentine._evolve_snapshot`) names the
same framework and checkpoint, the archive must match it exactly; otherwise
nothing is written (a re-import cannot rewrite a signed checkpoint). A pinned
optimizer key may not sign the selection records, so it is refused up front.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine._evolve_db import artifacts, db_sha256, variants


class ImportRefused(ValueError):
    """An import that would contradict a signed snapshot, or may not be signed."""


def _refuse_optimizer(key: Any, repo_path: Path | None) -> None:
    from opentine._key_roles import OPTIMIZER, KeyRoleError
    from opentine._key_roles_pin import resolve
    from opentine.promotion import _who

    if repo_path is None:
        return
    try:
        held = resolve(Path(repo_path) / ".tine").get("roles") or {}
    except KeyRoleError as exc:
        raise ImportRefused(f"key-role policy: {exc}") from exc
    if _who(key) in set(held.get(OPTIMIZER, [])):
        raise ImportRefused(f"{_who(key)} is a pinned optimizer key: it may not sign the "
                            "selection records of an import")  # fmt: skip


def _against_snapshot(db: dict[str, Any], folder: Path, repo_path: Path | None,
                     run: str) -> str | None:  # fmt: skip
    from opentine._evolve_snapshot import compare, snapshots

    which = (folder, repo_path, db["framework"], db["checkpoint"], run)
    trusted, _, other = snapshots(*which, revoked=True)  # a revoked key's still has to match
    if other and not trusted:
        raise ImportRefused(f"{db['checkpoint']} has a signed snapshot of another run: {other[0]}")
    if not trusted:
        return None
    if len(trusted) > 1:
        raise ImportRefused(f"{len(trusted)} trusted snapshots name {db['checkpoint']}")
    found = compare(trusted[0], db)
    if found:
        first = found[0]
        raise ImportRefused(f"the archive does not match the signed snapshot of "
                            f"{db['checkpoint']}: {first['code']} {first['program']} "
                            f"({len(found)} differences)")  # fmt: skip
    return db_sha256(trusted[0]) if snapshots(*which)[0] else None


def _generations(db: dict[str, Any]) -> dict[int | None, list[dict[str, Any]]]:
    out: dict[int | None, list[dict[str, Any]]] = {}
    for row in db["programs"]:
        out.setdefault(row["generation"], []).append(row)
    return dict(sorted(out.items(), key=lambda kv: (kv[0] is None, kv[0] or 0)))


def import_db(key: Any, db: dict[str, Any], *, run: str, folder: Path,
              repo_path: Path | None, loop: str | None = None,
              at: str | None = None) -> dict[str, Any]:  # fmt: skip
    """Record *db* in the lineage folder; ``{"ok", "variants", "selections", ...}``."""
    from opentine._lineage import record
    from opentine._lineage_selection import record as select

    _refuse_optimizer(key, repo_path)
    matched = _against_snapshot(db, Path(folder), repo_path, run)
    ids = variants(db)
    rows = []
    for row in db["programs"]:
        island = "" if row["island"] is None else f" island {row['island']}"
        rows.append(record(key, run=run, artifacts=artifacts(db, row), store=Path(folder),
                           parents=[ids[p] for p in row["parents"]],
                           selector=f"{db['framework']} {db['checkpoint']} program "
                                    f"{row['id']}{island}", loop=loop,
                           repo_path=repo_path, at=at)["variant"])  # fmt: skip
    selections = []
    for generation, members in _generations(db).items():
        body = {"stages": [], "candidates": [
            {"variant": ids[r["id"]], "verdict": r["status"], "stage": None,
             "reason": r["reason"]} for r in members]}  # fmt: skip
        parents = sorted(
            {ids[p] for r in members for p in r["parents"]} - set(ids[r["id"]] for r in members)
        )
        selections.append(select(key, run=run, body=body, store=Path(folder), parents=parents,
                                 generation=None if generation is None else str(generation),
                                 loop=loop, repo_path=repo_path, at=at))  # fmt: skip
    rejected = sum(1 for r in db["programs"] if r["status"] == "rejected")
    return {"ok": True, "framework": db["framework"], "framework_version": db["framework_version"],
            "checkpoint": db["checkpoint"], "db_sha256": db_sha256(db),
            "programs": len(db["programs"]), "rejected": rejected, "variants": rows,
            "selections": [s["selection"] for s in selections],
            "snapshot": matched}  # fmt: skip


__all__ = ["ImportRefused", "import_db"]
