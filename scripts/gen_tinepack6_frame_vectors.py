"""Write ``tests/vectors/tinepack6/frames.json``: TINEPACK6 frame vectors (0.99.15).

Each vector is a whole ``TINEPACK6`` pack and the Python reader's answer to it
(``inspect_pack``): the pack id, object ids and bodies' sha256 and the
shallow list, or the refusal's message and HEC reason code. The TS verifier
(``ts/verifier/test/pack6.test.ts``) must answer every vector the same way;
``tests/test_tinepack6_frames.py`` checks the file still is Python's answer.
A refusal whose detail is the zstd library's wording (``invalid compressed
pack: ...``, HEC ``backend``) is recorded without that detail, which varies by
library version. Crafted HEC1 sections and broken zstd frames come from
``_tinepack6_crafted.py``. The HEC1 engine's own vectors are ``manifest.json``
beside it::

    uv run python scripts/gen_tinepack6_frame_vectors.py
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import _tinepack6_crafted as crafted  # noqa: E402

from opentine import _bundle, _codec, _codec_long  # noqa: E402
from opentine.kernel import canonical_json, object_id  # noqa: E402
from opentine.repository import Repo  # noqa: E402
from opentine.repository._pack6 import MAGIC6, frame  # noqa: E402
from opentine.repository._pack6_build import _hec_pack, candidates  # noqa: E402
from opentine.repository.pack import inspect_pack  # noqa: E402

OUT = ROOT / "tests" / "vectors" / "tinepack6" / "frames.json"
HEC = ROOT / "tests" / "vectors" / "tinepack6"


def answer(pack: bytes) -> dict:
    """Python's answer to *pack* (the expectation every reader must match)."""
    try:
        pack_id, objects, shallow = inspect_pack(pack)
    except Exception as exc:  # noqa: BLE001 -- the refusal is the answer
        code, message = getattr(exc, "code", None), str(exc)
        if code == "backend" or message.startswith("invalid compressed pack: "):
            message = message.split(": ", 1)[0]  # the rest is the zstd library's wording
        return {"hec": code, "message": message, "ok": False}
    rows = [[oid, hashlib.sha256(raw).hexdigest()] for oid, raw in objects]
    return {"objects": rows, "ok": True, "pack_id": pack_id, "shallow": shallow}


def bundle() -> bytes:
    """A TINEPACK6 bundle of the last golden compat repository."""
    source = sorted((ROOT / "tests" / "fixtures" / "compat").glob("v*/repo"))[-1]
    with tempfile.TemporaryDirectory() as scratch:
        shutil.copytree(source, Path(scratch) / "repo")
        return _bundle.create(Repo.open(Path(scratch) / "repo"), pack_format="TINEPACK6")


def bundle_answer(data: bytes) -> dict:
    return {"hex": data.hex(), "pack": answer(_bundle.verify(data).pack)}


def _blob(body: bytes) -> tuple[str, bytes]:
    return object_id("blob", 1, body), b'{"encoding":"raw","schema":1,"type":"blob"}\n' + body


def assemble(
    header: dict, hec: bytes, frames: list[bytes], *, raw_header: bytes | None = None
) -> bytes:
    """A TINEPACK6 with any header (canonical unless *raw_header*), checksummed."""
    encoded = raw_header if raw_header is not None else canonical_json(header)
    payload = _codec._uvarint(len(encoded)) + encoded + hec + b"".join(frames)
    return MAGIC6 + hashlib.sha256(payload).digest() + payload


def _parts(pack: bytes) -> tuple[dict, bytes, list[bytes]]:
    payload = pack[len(MAGIC6) + 32 :]
    length, start = _codec._read_uvarint(payload, 0)
    header = json.loads(payload[start : start + length])
    end = start + length + header["hec_bytes"]
    frames, cursor = [], end
    for size, _ in header["plain_blocks"]:
        frames.append(payload[cursor : cursor + size])
        cursor += size
    return header, payload[start + length : end], frames


def _hec_rejects() -> list[tuple[str, bytes]]:
    """One HEC1 reject vector per reason code, framed as a TINEPACK6 HEC section."""
    manifest = json.loads((HEC / "manifest.json").read_text("utf-8"))
    out, seen = [], set()
    for vector in manifest["vectors"]:
        code = vector["expect"].get("code")
        # want-mismatch needs a want-set; the manifest's budget refusals fit a frame's budget
        if code is None or code in seen or code in ("want-mismatch", "budget"):
            continue
        seen.add(code)
        out.append((f"hec-{code}", (HEC / vector["pack"]).read_bytes()))
    return out


def build(source: bytes) -> list[dict]:
    _, objects, shallow = inspect_pack(_bundle.verify(source).pack)
    binary = _blob(bytes(range(256)) * 4)
    with_binary = sorted([*objects, binary])
    packs = {f"valid-{k}": v for k, v in candidates(with_binary, shallow).items()}
    packs["valid-hec-only"] = candidates(objects, shallow)["hec"]
    packs["valid-empty"] = frame(_hec_pack([], 19), [], [])
    header, hec, frames = _parts(packs["valid-split"])
    plain = [binary[1]]
    bad = {
        "truncated-frame": MAGIC6 + b"\0" * 8,
        "checksum": packs["valid-hec"][:-1] + bytes([packs["valid-hec"][-1] ^ 1]),
        "grammar": assemble({**header, "grammar": "opentine-2"}, hec, frames),
        "body": assemble({**header, "hec": "HEC2"}, hec, frames),
        "hec-bytes-negative": assemble({**header, "hec_bytes": -1}, hec, frames),
        "hec-bytes-bool": assemble({**header, "hec_bytes": True}, hec, frames),
        "hec-bytes-long": assemble({**header, "hec_bytes": len(hec) + 1}, hec, frames),
        "plain-blocks-shape": assemble({**header, "plain_blocks": [[1, 2, 3]]}, hec, frames),
        "shallow-not-list": assemble({**header, "shallow": {}}, hec, frames),
        "version": assemble({**header, "version": 2}, hec, frames),
        "extra-key": assemble({**header, "zz": 1}, hec, frames),
        "non-canonical-header": assemble(
            header, hec, frames, raw_header=json.dumps(header).encode()
        ),
        "plain-over-budget": assemble({**header, "plain_blocks": [[0, 0], [0, 1 << 29]]}, hec, []),
        "plain-manifest-cap": assemble({**header, "plain_blocks": [[0, 1 << 20], [0, 1]]}, hec, []),
        "plain-corrupt": assemble(
            header, hec, [frames[0][:-1] + bytes([frames[0][-1] ^ 0xFF]), *frames[1:]]
        ),
        "hec-truncated": assemble({**header, "hec_bytes": len(hec) - 1}, hec[:-1], frames),
        "plain-bad-object": _plain_pack(header, hec, [b"not an object"]),
        "plain-bad-envelope": _plain_pack(header, hec, [b'{"type":"blob"}\nx']),
        "plain-sizes": _plain_pack(header, hec, plain, sizes=[len(plain[0]) + 1]),
        "duplicate": frame(hec, [raw for _, raw in objects[:1]], shallow),
        "shallow-overlap": frame(hec, plain, [binary[0]]),
        "shallow-unsorted": assemble(
            {**header, "shallow": [f"blob:sha256:{c * 64}" for c in "fe"]}, hec, frames
        ),
        "shallow-bad-oid": frame(hec, plain, ["not-an-oid"]),
    }
    for name, section in _hec_rejects():
        bad[name] = frame(section, [], [])
    for name, section in crafted.hec_sections(budget_over=1 << 30).items():
        bad[name] = frame(section, [], [])
    _, hec_valid, _ = _parts(packs["valid-hec"])
    bad["hec-zstd-checksum"] = frame(crafted.bad_checksum(hec_valid), [], [])
    bad["hec-zstd-overlong"] = frame(crafted.overlong(hec_valid), [], [])
    plain_header, plain_hec, plain_frames = _parts(packs["valid-plain"])
    last = plain_frames[-1]  # its last byte is the frame's content checksum
    bad["plain-zstd-checksum"] = assemble(
        plain_header, plain_hec, [*plain_frames[:-1], last[:-1] + bytes([last[-1] ^ 0xFF])]
    )
    bad["plain-sizes-before-body"] = _sizes_before_body(header, hec, binary[1])
    out = [{"name": n, "pack_hex": p.hex(), "expect": answer(p)} for n, p in packs.items()]
    out += [{"name": n, "pack_hex": p.hex(), "expect": answer(p)} for n, p in bad.items()]
    return out


def _plain_pack(
    header: dict, hec: bytes, raws: list[bytes], sizes: list[int] | None = None
) -> bytes:
    blocks = [canonical_json({"objects": sizes or [len(r) for r in raws]}), b"".join(raws)]
    frames = _codec_long.compress_blocks(blocks)
    plain_blocks = [[len(f), len(b)] for f, b in zip(frames, blocks)]
    return assemble({**header, "plain_blocks": plain_blocks}, hec, frames)


def _sizes_before_body(header: dict, hec: bytes, raw: bytes) -> bytes:
    """A wrong size list (block 0) and a corrupt body block: the size list is refused first."""
    blocks = [canonical_json({"objects": [len(raw) + 1]}), raw]
    frames = _codec_long.compress_blocks(blocks)
    body = bytearray(frames[1])
    body[3] ^= 0xFF
    plain_blocks = [[len(f), len(b)] for f, b in zip(frames, blocks)]
    return assemble({**header, "plain_blocks": plain_blocks}, hec, [frames[0], bytes(body)])


def main() -> int:
    source = bundle()
    vectors = build(source)
    doc = {
        "description": "TINEPACK6 frame vectors: each pack (and one bundle) and the Python "
        "reader's answer (inspect_pack). expect is {ok: true, pack_id, objects: "
        "[[oid, sha256 of the canonical bytes]], shallow} or {ok: false, message, "
        "hec: HEC reason code or null}.",
        "bundle": bundle_answer(source),
        "format": "tinepack6-frame-vectors-1",
        "vectors": vectors,
    }
    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(OUT, len(vectors))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
