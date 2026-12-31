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
#: Its bytes fill base64 groups of three exactly, so its text ends without padding.
WHOLE = next(
    o
    for o in (ObjectEnvelope.create("blob", b"x" * n) for n in range(3))
    if len(o.encode()) % 3 == 0
)


def v3(**entry) -> bytes:
    row = {"data": base64.b64encode(RAW).decode(), "id": OBJECT.oid, **entry}
    body = canonical_json({"objects": [row], "shallow": [], "version": 1})
    return b"TINEPACK3\0" + hashlib.sha256(body).digest() + zlib.compress(body, 9)


def _frame(magic: bytes, header: dict, body: bytes) -> bytes:
    encoded = canonical_json(header)
    payload = _codec._uvarint(len(encoded)) + encoded + body
    return magic + hashlib.sha256(payload).digest() + payload


def v4(code: int = _codec.ZLIB, frame: bytes | None = None, size: bytes | None = None,
       **header) -> bytes:  # fmt: skip
    fields = {"codec": "zlib", "objects": [[OBJECT.oid, len(RAW)]], "shallow": [], "version": 1}
    frame = zlib.compress(RAW, 9) if frame is None else frame
    body = _codec.MAGIC + bytes([code]) + (size or _codec._uvarint(len(RAW))) + frame
    return _frame(_pack4.MAGIC4, {**fields, **header}, body)


def v5(shallow: object) -> bytes:
    manifest = canonical_json({"objects": [[0, len(RAW), len(RAW)]], "shallow": shallow})
    frames = _codec_long.compress_blocks([manifest, RAW])
    sizes = [[len(f), n] for f, n in zip(frames, (len(manifest), len(RAW)))]
    header = {"blocks": sizes, "version": 1, "window_log": _codec_long.WINDOW_LOG}
    return _frame(_pack5.MAGIC5, header, b"".join(frames))


def v5_cut(taken: int = 0, early: int = 0) -> bytes:
    """An object in two stored zstd blocks, the first chunk ending *taken* bytes past its own.

    Its declared size counts *early* of the bytes that belong to the second block.
    """
    noise = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(8))
    raw = ObjectEnvelope.create("blob", noise).encode()
    manifest = canonical_json({"objects": [[0, len(raw), len(raw)]], "shallow": []})
    parts = [manifest, raw[:200], raw[200:]]
    frames = _codec_long.compress_blocks(parts)
    sizes = [[len(f), len(p)] for f, p in zip(frames, parts, strict=True)]
    for row, sign in ((sizes[1], 1), (sizes[2], -1)):
        row[0] += sign * taken
        row[1] += sign * early
    header = {"blocks": sizes, "version": 1, "window_log": _codec_long.WINDOW_LOG}
    return _frame(_pack5.MAGIC5, header, b"".join(frames))


def v3_padded(tail: str) -> bytes:
    return v3(data=base64.b64encode(WHOLE.encode()).decode() + tail, id=WHOLE.oid)


def cases() -> dict[str, tuple[bytes, bool]]:
    zstd = _codec.compress_frame(RAW, "zstd")
    return {
        "v3": (v3(), True),
        "v3-null-id": (v3(id=None), False),
        "v3-number-id": (v3(id=7), False),
        "v3-number-data": (v3(data=7), False),
        **{f"v3-data-and-{t!r}": (v3_padded(t), False) for t in ("=", "==", "===", "\n")},
        "v4-zlib": (v4(), True),
        "v4-zstd": (v4(_codec.ZSTD, zstd, codec="zstd"), True),
        "v4-stored": (v4(_codec.RAW, RAW), True),
        "v4-zstd-named-zlib": (v4(_codec.ZSTD, zstd), False),
        "v4-zlib-named-zstd": (v4(codec="zstd"), False),
        "v4-xz": (v4(_codec.XZ, _codec_xz.compress(RAW, 6, ValueError)), False),
        "v4-true-version": (v4(version=True), False),
        "v4-long-size": (v4(size=b"\x80\x00"), False),
        "v4-endless-size": (v4(size=b"\xff" * 12), False),
        "v5": (v5([]), True),
        **{f"v5-shallow-{json.dumps(v)}": (v5(v), False) for v in (7, None, True, "a", {}, [7])},
        "v5-cut-in-a-stored-block": (v5_cut(taken=5), False),
        "v5-cut-in-a-stored-block-sized-to-match": (v5_cut(taken=5, early=2), False),
    }


def main() -> None:
    rows = [
        {"name": name, "ok": ok, "pack": base64.b64encode(pack).decode()}
        for name, (pack, ok) in cases().items()
    ]
    PATH.write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
