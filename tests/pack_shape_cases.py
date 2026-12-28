"""TINEPACK3, 4 and 5 packs whose manifests are not what the format says.

``python -m tests.pack_shape_cases`` writes ``tests/data/pack_shapes.json``: the Python and
the TypeScript reader both answer each case (``test_pack_shapes.py``,
``ts/verifier/test/packshapes.test.ts``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import zlib
from pathlib import Path

from opentine import _codec, _codec_long, _codec_xz
from opentine.kernel import ObjectEnvelope, canonical_json
from opentine.repository import _pack4, _pack5

PATH = Path(__file__).resolve().parent / "data" / "pack_shapes.json"
OBJECT = ObjectEnvelope.create("blob", b'{"a":1}' * 200)
RAW = OBJECT.encode()


def v3(**entry) -> bytes:
    row = {"data": base64.b64encode(RAW).decode(), "id": OBJECT.oid, **entry}
    body = canonical_json({"objects": [row], "shallow": [], "version": 1})
    return b"TINEPACK3\0" + hashlib.sha256(body).digest() + zlib.compress(body, 9)


def _frame(magic: bytes, header: dict, body: bytes) -> bytes:
    encoded = canonical_json(header)
    payload = _codec._uvarint(len(encoded)) + encoded + body
    return magic + hashlib.sha256(payload).digest() + payload


def v4(code: int = _codec.ZLIB, frame: bytes | None = None, **header) -> bytes:
    fields = {"codec": "zlib", "objects": [[OBJECT.oid, len(RAW)]], "shallow": [], "version": 1}
    frame = zlib.compress(RAW, 9) if frame is None else frame
    body = _codec.MAGIC + bytes([code]) + _codec._uvarint(len(RAW)) + frame
    return _frame(_pack4.MAGIC4, {**fields, **header}, body)


def v5(shallow: object) -> bytes:
    manifest = canonical_json({"objects": [[0, len(RAW), len(RAW)]], "shallow": shallow})
    frames = _codec_long.compress_blocks([manifest, RAW])
    sizes = [[len(f), n] for f, n in zip(frames, (len(manifest), len(RAW)))]
    header = {"blocks": sizes, "version": 1, "window_log": _codec_long.WINDOW_LOG}
    return _frame(_pack5.MAGIC5, header, b"".join(frames))


def cases() -> dict[str, tuple[bytes, bool]]:
    zstd = _codec.compress_frame(RAW, "zstd")
    return {
        "v3": (v3(), True),
        "v3-null-id": (v3(id=None), False),
        "v3-number-id": (v3(id=7), False),
        "v4-zlib": (v4(), True),
        "v4-zstd": (v4(_codec.ZSTD, zstd, codec="zstd"), True),
        "v4-stored": (v4(_codec.RAW, RAW), True),
        "v4-zstd-named-zlib": (v4(_codec.ZSTD, zstd), False),
        "v4-zlib-named-zstd": (v4(codec="zstd"), False),
        "v4-xz": (v4(_codec.XZ, _codec_xz.compress(RAW, 6, ValueError)), False),
        "v4-true-version": (v4(version=True), False),
        "v5": (v5([]), True),
        **{f"v5-shallow-{json.dumps(v)}": (v5(v), False) for v in (7, None, True, "a", {}, [7])},
    }


def main() -> None:
    rows = [
        {"name": name, "ok": ok, "pack": base64.b64encode(pack).decode()}
        for name, (pack, ok) in cases().items()
    ]
    PATH.write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
