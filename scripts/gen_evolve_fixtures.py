"""Write the committed optimizer checkpoint fixtures in tests/fixtures/evolve (0.98).

The layouts are the ones the built-in adapters assume (docs/LINEAGE.md); they
are written byte-for-byte reproducibly (fixed timestamps, sorted members).
Run ``python scripts/gen_evolve_fixtures.py`` to rewrite them.
"""

from __future__ import annotations

import gzip
import io
import json
import sqlite3
import tarfile
import tempfile
import zipfile
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "evolve"


def _json(doc: object) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def openevolve() -> dict[str, bytes]:
    base = "checkpoint_12/"
    rows = [("p0", None, 0, 0, "0.10"), ("p1", "p0", 1, 0, "0.40"), ("p2", "p0", 1, 1, "0.35"),
            ("p3", "p1", 2, 0, "0.72"), ("p4", "p1", 2, None, "0.05")]  # fmt: skip
    meta = {"islands": [["p0", "p1", "p3"], ["p2"]], "archive": ["p1", "p3"],
            "best_program_id": "p3", "last_iteration": 12, "current_island": 0}  # fmt: skip
    files = {base + "metadata.json": _json(meta)}
    for ident, parent, gen, island, combined in rows:
        meta = {} if island is None else {"island": island}
        files[f"{base}programs/{ident}.json"] = _json({
            "id": ident, "code": f"def solve():\n    return {ident!r}\n", "language": "python",
            "parent_id": parent, "generation": gen, "iteration_found": gen * 4,
            "metrics": {"combined_score": float(combined), "runs_ok": 1}, "metadata": meta,
        })  # fmt: skip
    return files


def shinka() -> dict[str, bytes]:
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "evolution_db.sqlite"
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE programs (id TEXT PRIMARY KEY, code TEXT, parent_id TEXT, "
                     "generation INTEGER, island_idx INTEGER, combined_score REAL, "
                     "correct INTEGER, public_metrics TEXT)")  # fmt: skip
        rows = [("s0", None, 0, 0, 0.2, 1), ("s1", "s0", 1, 0, 0.5, 1), ("s2", "s0", 1, 1, 0.0, 0),
                ("s3", "s1", 2, 0, 0.8, 1), ("s4", "s1", 2, 1, 0.6, 1)]  # fmt: skip
        for ident, parent, gen, island, best, ok in rows:
            conn.execute("INSERT INTO programs VALUES (?, ?, ?, ?, ?, ?, ?, '{}')",
                         (ident, f"print({ident!r})\n", parent, gen, island, best, ok))  # fmt: skip
        conn.commit()
        conn.close()
        return {"results/evolution_db.sqlite": path.read_bytes()}


def dgm() -> dict[str, bytes]:
    lines = [{"generation": 1, "children": ["a1", "b2"], "children_compiled": ["a1"],
              "archive": ["initial", "a1"]},
             {"generation": 2, "children": ["c3", "d4"], "children_compiled": ["c3", "d4"],
              "archive": ["initial", "a1", "d4"]}]  # fmt: skip
    files = {"output_dgm/dgm_metadata.jsonl": b"".join(
        json.dumps(x, sort_keys=True).encode() + b"\n" for x in lines)}  # fmt: skip
    runs = [("initial", None, 0.30), ("a1", "initial", 0.42), ("b2", "initial", 0.0),
            ("c3", "a1", 0.40), ("d4", "a1", 0.51)]  # fmt: skip
    for ident, parent, accuracy in runs:
        files[f"output_dgm/{ident}/metadata.json"] = _json({
            "run_id": ident, "parent_commit": parent,
            "overall_performance": {"accuracy_score": accuracy, "total_submitted_instances": 10},
        })  # fmt: skip
        files[f"output_dgm/{ident}/model_patch.diff"] = f"--- a/x\n+++ b/x\n+{ident}\n".encode()
    return files


def write_zip(path: Path, files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data, zipfile.ZIP_DEFLATED)


def tar_bytes(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    write_zip(OUT / "openevolve.zip", openevolve())
    (OUT / "shinka.tar.gz").write_bytes(gzip.compress(tar_bytes(shinka()), mtime=0))
    (OUT / "dgm.tar").write_bytes(tar_bytes(dgm()))


if __name__ == "__main__":
    main()
