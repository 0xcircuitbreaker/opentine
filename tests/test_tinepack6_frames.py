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
import re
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
    # every reason code a frame can reach (want-mismatch needs a want-set; a frame has none)
    assert codes == set(REASON_CODES) - {"want-mismatch"}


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
    """The TS tests that check these vectors run, and cover every vector.

    Node is not needed here: this pins what ``npm test`` runs (every test file,
    so none is silently left out), that the TS tests read these files, and that
    every refusal without a HEC reason code has the TS verifier's frozen code
    listed in ``pack6.test.ts`` (which fails on a missing or wrong one).
    """
    script = json.loads((TS / "package.json").read_text("utf-8"))["scripts"]["test"]
    ran = set(re.findall(r"dist/test/([\w.]+)\.test\.js", script))
    assert ran == {p.name[: -len(".test.ts")] for p in (TS / "test").glob("*.test.ts")}
    assert "pack6" in ran and "hec" in ran
    pack_ts = (TS / "src" / "pack.ts").read_text("utf-8")
    assert "unsupported pack format TINEPACK6" not in pack_ts
    assert "return inspectV6(data, maxBody)" in pack_ts
    pack6_test = (TS / "test" / "pack6.test.ts").read_text("utf-8")
    assert '"tinepack6", "frames.json"' in pack6_test
    assert '"manifest.json"' in (TS / "test" / "hec.test.ts").read_text("utf-8")
    table = pack6_test[pack6_test.index("const CODES") :]
    table = table[: table.index("};")]
    listed = set(re.findall(r'^\s*"?([\w-]+)"?: "pack\.[\w.-]+",$', table, re.M))
    refused = {
        v["name"] for v in DOC["vectors"] if not v["expect"]["ok"] and not v["expect"]["hec"]
    }
    assert listed == refused
