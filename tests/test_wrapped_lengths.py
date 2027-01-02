"""The length in a ``TINEZ1`` header has one spelling, and every reader refuses the others.

``tests/data/wrapped_lengths.json`` holds wrapped bodies whose declared length is written in
its shortest form, padded, or too long (SPEC 2.3). The package, ``tine-verify.pyz``'s reader
and the minimal verifier answer it here, and so does the committed browser verifier; the TS
verifier answers it in ``ts/verifier/test/wrappedlengths.test.ts``.
"""

from __future__ import annotations

import json
import runpy
import shutil
import subprocess
import sys
import zlib
from functools import partial
from pathlib import Path

import pytest

from opentine import _codec
from opentine._pyz import _load

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "data" / "wrapped_lengths.json"
NODE = shutil.which("node")
BODY = b'{"kind":"example","text":"' + b"a" * 200 + b'"}'
CHECK = """
import { readFileSync } from "node:fs";
import { verifyArtifact } from "./tine-verifier.js";
const held = JSON.parse(readFileSync(process.argv[1], "utf8"));
const out = {};
for (const row of held.cases) {
  const report = await verifyArtifact(Uint8Array.from(Buffer.from(row.data, "hex")));
  out[row.id] = !/length is/.test(report.integrity.reason);
}
console.log(JSON.stringify(out));
"""


def _padded(size: int, width: int) -> bytes:
    """*size* as a LEB128 varint of exactly *width* bytes."""
    digits = [(size >> (7 * i)) & 0x7F for i in range(width)]
    return bytes([d | 0x80 for d in digits[:-1]] + digits[-1:])


def _stored(body: bytes) -> bytes:
    """*body* as a zlib stream of one stored block.

    Written by hand: compressors differ (Python 3.14 on Windows has zlib-ng), and the
    fixture has to be the same everywhere.
    """
    size = len(body).to_bytes(2, "little")
    other = bytes(byte ^ 0xFF for byte in size)
    return b"\x78\x01\x01" + size + other + body + zlib.adler32(body).to_bytes(4, "big")


def build() -> dict:
    shortest = len(_codec._uvarint(len(BODY)))
    rows = []
    for name, code, frame in (("raw", 0, BODY), ("zlib", 1, _stored(BODY))):
        for width in (shortest, shortest + 1, 10, 11):
            head = _codec.MAGIC + bytes([code]) + _padded(len(BODY), width)
            rows.append({"id": f"{name}-{width}-bytes", "ok": width == shortest,
                         "data": (head + frame).hex()})  # fmt: skip
    return {"about": "TINEZ1 bodies and whether a reader opens them (py, pyz, minimal, ts and "
                     "browser); regenerate with python -m tests.test_wrapped_lengths",
            "body": BODY.decode(), "cases": rows}  # fmt: skip


HELD = json.loads(FIXTURE.read_bytes()) if FIXTURE.exists() else {"cases": []}


def test_the_fixture_is_current() -> None:
    assert build() == HELD


@pytest.mark.parametrize("reader", ["package", "pyz", "minimal"])
def test_every_reader_opens_only_the_shortest_length(reader) -> None:
    minimal = ROOT / "docs" / "conformance" / "minimal_verifier.py"
    unwrap = {"package": partial(_codec.unwrap, limit=1 << 20), "pyz": _load.unwrap}.get(reader)
    unwrap = unwrap or runpy.run_path(str(minimal), run_name="minimal")["unwrap"]
    found = {}
    for row in HELD["cases"]:
        try:
            found[row["id"]] = unwrap(bytes.fromhex(row["data"])) == BODY
        except ValueError as exc:
            assert "length" in str(exc) or "truncated" in str(exc)
            found[row["id"]] = False
    assert found == {row["id"]: row["ok"] for row in HELD["cases"]}


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_browser_verifier_opens_only_the_shortest_length() -> None:
    argv = [NODE, "--input-type=module", "-e", CHECK, FIXTURE.as_posix()]
    done = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", timeout=120,
                          cwd=ROOT / "opentine" / "data" / "ui")  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == {row["id"]: row["ok"] for row in HELD["cases"]}


if __name__ == "__main__":
    FIXTURE.write_bytes((json.dumps(build(), indent=1, sort_keys=True) + "\n").encode())
    sys.stdout.write(f"{FIXTURE}\n")
