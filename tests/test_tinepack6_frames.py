"""0.99.15: the TINEPACK6 frame vectors are still the Python reader's answers.

``tests/vectors/tinepack6/frames.json`` (``scripts/gen_tinepack6_frame_vectors.py``)
holds whole TINEPACK6 packs and what ``inspect_pack`` answers for each; the TS
verifier's ``test/pack6.test.ts`` must give the same answers. If the Python
reader changes an answer, this fails until the vectors are regenerated, so the
two readers cannot drift apart silently.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from opentine import _bundle
from opentine._hec import REASON_CODES
from opentine.repository import _pack6

ROOT = Path(__file__).resolve().parents[1]
DOC = json.loads((ROOT / "tests" / "vectors" / "tinepack6" / "frames.json").read_text("utf-8"))
SCRIPT = ROOT / "scripts" / "gen_tinepack6_frame_vectors.py"
TS = ROOT / "ts" / "verifier"


def _generator():
    spec = importlib.util.spec_from_file_location("gen_tinepack6_frame_vectors", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_vectors_cover_valid_packs_and_hec_refusals():
    vectors = DOC["vectors"]
    assert len({v["name"] for v in vectors}) == len(vectors)
    assert sum(v["expect"]["ok"] for v in vectors) >= 5
    codes = {v["expect"]["hec"] for v in vectors if not v["expect"]["ok"]} - {None}
    assert len(codes) >= 8 and codes <= set(REASON_CODES)


@pytest.mark.skipif(not _pack6.available(), reason="TINEPACK6 needs zstd")
def test_every_frame_vector_is_the_python_answer():
    answer = _generator().answer
    wrong = [
        v["name"] for v in DOC["vectors"] if answer(bytes.fromhex(v["pack_hex"])) != v["expect"]
    ]
    assert wrong == []
    pack = _bundle.verify(bytes.fromhex(DOC["bundle"]["hex"])).pack
    assert answer(pack) == DOC["bundle"]["pack"] and DOC["bundle"]["pack"]["ok"]


def test_the_ts_verifier_reads_tinepack6_and_runs_both_vector_sets():
    scripts = json.loads((TS / "package.json").read_text("utf-8"))["scripts"]["test"]
    assert "dist/test/pack6.test.js" in scripts and "dist/test/hec.test.js" in scripts
    pack_ts = (TS / "src" / "pack.ts").read_text("utf-8")
    assert "unsupported pack format TINEPACK6" not in pack_ts
    assert "return inspectV6(data, maxBody)" in pack_ts
    for name in ("pack6.test.ts", "hec.test.ts"):
        assert "tinepack6" in (TS / "test" / name).read_text("utf-8")
