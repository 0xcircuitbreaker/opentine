"""Both readers' answers to the same packs."""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from opentine.kernel import KernelError
from opentine.repository.pack import inspect_pack
from tests.packfuzz import cost
from tests.packfuzz.packs import generate

ROOT = Path(__file__).resolve().parents[2]
DIST = ROOT / "ts" / "verifier" / "dist"
MAX_BODY = 1 << 22
LIMIT = 60  # seconds for a batch in the TypeScript reader, which takes about two


def python_answer(pack: bytes) -> str:
    """``ok ID DIGEST SHALLOW...``, ``refused HEC-CODE`` or ``crash WHY``."""
    try:
        pack_id, rows, shallow = inspect_pack(pack, max_body=MAX_BODY)
    except KernelError as exc:
        return f"refused {getattr(exc, 'code', '')}".strip()
    except Exception as exc:  # noqa: BLE001 - anything else is what the fuzzer looks for
        return f"crash {exc!r}"
    digest = hashlib.sha256()
    for oid, raw in rows:
        digest.update(oid.encode() + b"\0" + raw)
    return " ".join(["ok", pack_id, digest.hexdigest(), *shallow])


def typescript() -> str | None:
    """Why the TypeScript reader cannot run here, or None."""
    if shutil.which("node") is None:
        return "node is not installed"
    if not (DIST / "src" / "pack.js").is_file():
        return "the TypeScript verifier is not built (npm run build in ts/verifier)"
    return None


def typescript_answers(packs: list[bytes]) -> list[str]:
    with tempfile.TemporaryDirectory(prefix="tine-packfuzz-") as scratch:
        path = Path(scratch) / "packs"
        path.write_bytes(b"".join(struct.pack(">I", len(p)) + p for p in packs))
        script = Path(__file__).with_name("verdicts.mjs")
        argv = ["node", str(script), str(DIST), str(path), str(MAX_BODY)]
        limit = LIMIT if len(packs) > 1 else 10
        try:
            done = subprocess.run(argv, check=True, capture_output=True, timeout=limit,
                                  stdin=subprocess.DEVNULL)  # fmt: skip
        except subprocess.TimeoutExpired:  # one pack never ends: halve until it is alone
            if len(packs) == 1:
                return ["hang"]
            half = len(packs) // 2
            return [*typescript_answers(packs[:half]), *typescript_answers(packs[half:])]
    answers = [json.loads(line) for line in done.stdout.decode("utf-8").splitlines()]
    assert len(answers) == len(packs)
    return answers


def agree(ours: str, theirs: str, damaged: bool) -> bool:
    """The same answer; or, for a damaged frame only, a refusal of the compression."""
    if theirs in ("refused backend", "refused compression") and damaged:
        return not ours.startswith("crash")
    return ours == theirs.replace(" compression", "")


def problems(seed: int, indexes: range, *, ts: bool, cost_every: int = 1) -> list[dict]:
    """What is wrong with the readers on those packs: ``{index, format, pack, why}``."""
    made = [generate(seed, i) for i in indexes]
    ours = [python_answer(pack.data) for pack in made]
    theirs = typescript_answers([pack.data for pack in made]) if ts else ours
    found = []
    for index, (name, pack, damaged), py, js in zip(indexes, made, ours, theirs, strict=True):
        why = None
        if py.startswith("crash") or not agree(py, js, damaged):
            why = f"python: {py[:200]}" + (f"; typescript: {js[:200]}" if ts else "")
        elif index % cost_every == 0 or name == "v6-expanding":
            why = cost.over(pack)
        if why:
            found.append({"index": index, "format": name, "pack": pack, "why": why})
    return found
