"""Built-in checkpoint readers: OpenEvolve, ShinkaEvolve and DGM (0.98, experimental).

None of these layouts is published as a stable format upstream. Each reader
follows the layout of its committed fixture (``tests/fixtures/evolve/``),
documented in docs/LINEAGE.md as *assumed*, and pins it as ``FORMAT``: a
checkpoint in any other layout is refused rather than guessed at.

* **OpenEvolve** (assumed): one ``metadata.json`` with ``islands`` (lists of
  program ids) and ``last_iteration``, and ``programs/ID.json`` per program
  with ``id``, ``code``, ``parent_id``, ``generation``, ``metrics`` and
  ``metadata.island``. A program on no island is a reject.
* **ShinkaEvolve** (assumed): ``evolution_db.sqlite`` with a ``programs``
  table (``id``, ``code``, ``parent_id``, ``generation``, ``island_idx``,
  ``combined_score``, ``correct``). A program with ``correct = 0`` is a reject.
* **DGM** (assumed): ``dgm_metadata.jsonl``, one line per generation with
  ``generation``, ``children``, ``children_compiled`` and ``archive``, and
  ``ID/metadata.json`` per run with ``run_id``, ``parent_commit``,
  ``overall_performance`` and the patch ``ID/model_patch.diff`` as its code. A
  child that did not compile or was not added to the archive is a reject.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from opentine._evolve_archive import ArchiveError, load_json
from opentine._evolve_db import ProgramDBError, build, code_sha256, score, scores

FORMAT = {"openevolve": "fixture-layout-1", "shinka": "fixture-layout-1",
          "dgm": "fixture-layout-1"}  # fmt: skip


def _one(members: dict[str, bytes], basename: str) -> tuple[str, bytes]:
    found = [(k, v) for k, v in members.items() if k.rsplit("/", 1)[-1] == basename]
    if len(found) != 1:
        raise ArchiveError(f"expected one {basename}, found {len(found)}")
    return found[0]


def _row(ident: Any, code: Any, parents: list, generation: Any, island: Any,
         found: dict[str, str], rejected: str) -> dict[str, Any]:  # fmt: skip
    if not isinstance(ident, str):
        raise ProgramDBError(f"program id {ident!r} is not text")
    return {"id": ident, "code_sha256": code_sha256(code, f"program {ident}"),
            "parents": parents, "generation": generation, "island": island, "scores": found,
            "status": "rejected" if rejected else "accepted", "reason": rejected}  # fmt: skip


def openevolve(members: dict[str, bytes]) -> dict[str, Any]:
    where, raw = _one(members, "metadata.json")
    meta = load_json(raw, where)
    base = where.rsplit("/", 1)[0] + "/" if "/" in where else ""
    if not (isinstance(meta, dict) and isinstance(meta.get("islands"), list)):
        raise ProgramDBError(f"{where}: islands are a list")
    placed: dict[str, int] = {}
    for index, island in enumerate(meta["islands"]):
        for ident in island if isinstance(island, list) else [None]:
            if not isinstance(ident, str) or ident in placed:
                raise ProgramDBError(f"{where}: island {index} lists an invalid or placed id")
            placed[ident] = index
    rows = []
    for name, data in members.items():
        if not (name.startswith(base + "programs/") and name.endswith(".json")):
            continue
        doc = load_json(data, name)
        if not isinstance(doc, dict) or name != f"{base}programs/{doc.get('id')}.json":
            raise ProgramDBError(f"{name}: a program file is named by its id")
        ident, parent = doc["id"], doc.get("parent_id")
        extra = doc.get("metadata") or {}
        island = extra.get("island") if isinstance(extra, dict) else None
        if ident in placed and island is not None and island != placed[ident]:
            raise ProgramDBError(f"program {ident}: on island {placed[ident]}, claims {island}")
        rows.append(_row(ident, doc.get("code"), [parent] if parent else [],
                         doc.get("generation"), placed.get(ident, island),
                         scores(doc.get("metrics", {}), f"program {ident}"),
                         "" if ident in placed else "not in the island population"))  # fmt: skip
    if set(placed) - {r["id"] for r in rows}:
        raise ProgramDBError(f"{where}: an island lists a program the archive does not hold")
    last = meta.get("last_iteration")
    if type(last) is not int:
        raise ProgramDBError(f"{where}: last_iteration is a whole number")
    return build("openevolve", FORMAT["openevolve"], f"iteration-{last}", rows)


_SHINKA_COLUMNS = ("id", "code", "parent_id", "generation", "island_idx", "combined_score",
                   "correct")  # fmt: skip


def shinka(members: dict[str, bytes]) -> dict[str, Any]:
    where, raw = _one(members, "evolution_db.sqlite")
    conn = sqlite3.connect(":memory:")
    try:
        conn.deserialize(raw)
        conn.execute("PRAGMA query_only = 1")
        kinds = conn.execute("SELECT type FROM sqlite_master WHERE name = 'programs'").fetchall()
        if kinds != [("table",)]:
            raise ProgramDBError(f"{where}: programs is not one table")
        cols = ", ".join(_SHINKA_COLUMNS)
        found = conn.execute(f"SELECT {cols} FROM programs ORDER BY id").fetchall()  # noqa: S608
    except sqlite3.Error as exc:
        raise ArchiveError(f"{where}: {exc}") from exc
    finally:
        conn.close()
    rows = []
    for ident, code, parent, generation, island, combined, correct in found:
        if type(generation) is not int or correct not in (0, 1):
            raise ProgramDBError(f"program {ident}: generation is a number, correct is 0 or 1")
        best = {} if combined is None else {"combined_score": score(combined, f"program {ident}")}
        rows.append(_row(ident, code, [parent] if parent else [], generation, island, best,
                         "" if correct else "incorrect"))  # fmt: skip
    last = max((r["generation"] for r in rows), default=0)
    return build("shinka", FORMAT["shinka"], f"generation-{last}", rows)


def _ids(line: dict, key: str, where: str) -> list[str]:
    value = line.get(key, [])
    if not (isinstance(value, list) and all(isinstance(v, str) for v in value)):
        raise ProgramDBError(f"{where}: {key} is a list of run ids")
    return value


def dgm(members: dict[str, bytes]) -> dict[str, Any]:
    where, raw = _one(members, "dgm_metadata.jsonl")
    base = where.rsplit("/", 1)[0] + "/" if "/" in where else ""
    born: dict[str, tuple[int, str]] = {}
    last = -1
    for number, text in enumerate(raw.split(b"\n"), 1):
        if not text.strip():
            continue
        line = load_json(text, f"{where}:{number}")
        if not isinstance(line, dict) or type(line.get("generation")) is not int:
            raise ProgramDBError(f"{where}:{number}: a line names its generation")
        archive, compiled = set(_ids(line, "archive", where)), set(_ids(line, "children_compiled",
                                                                          where))  # fmt: skip
        for child in _ids(line, "children", where):
            if child in born:
                raise ProgramDBError(f"{where}: run {child} is a child twice")
            why = ("" if child in archive else "not added to the archive") if child in compiled \
                else "did not compile"  # fmt: skip
            born[child] = (line["generation"], why)
        last = max(last, line["generation"])
    rows = []
    for name in members:
        if not name.startswith(base) or not name.endswith("/metadata.json") or name == where:
            continue
        ident = name[len(base) :].rsplit("/", 1)[0]
        doc = load_json(members[name], name)
        if not isinstance(doc, dict) or doc.get("run_id") != ident:
            raise ProgramDBError(f"{name}: run_id is not its folder {ident!r}")
        patch = members.get(f"{base}{ident}/model_patch.diff", b"")
        parent = doc.get("parent_commit")
        generation, why = born.get(ident, (0, "")) if ident != "initial" else (0, "")
        rows.append(_row(ident, patch.decode("utf-8"), [parent] if parent else [], generation,
                         None, scores(doc.get("overall_performance") or {}, f"run {ident}"),
                         why))  # fmt: skip
    if set(born) - {r["id"] for r in rows}:
        raise ProgramDBError(f"{where}: a child run has no metadata.json in the archive")
    return build("dgm", FORMAT["dgm"], f"generation-{max(last, 0)}", rows)


READERS = {"openevolve": openevolve, "shinka": shinka, "dgm": dgm}

__all__ = ["FORMAT", "READERS", "dgm", "openevolve", "shinka"]
