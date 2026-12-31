"""Packs that make an HEC1 decoder derive a lot: the cases of ``tests/data/hec_work.json``.

``python -m tests.hec_work_cases`` writes the file; the Python and the TypeScript reader
both answer it (``test_hec_work.py``, ``ts/verifier/test/hecwork.test.ts``). ``ref`` is the
plain definition of ``legacy_step_id`` the derivation is compared with.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
from pathlib import Path

from opentine import _hec
from opentine._hec import _backend, _container
from opentine._hec._core import STREAMS, uv
from opentine._hec._strict_json import _parse_int, canonical_v2
from opentine.kernel import canonical_json

PATH = Path(__file__).resolve().parent / "data" / "hec_work.json"
BLOB = b'{"encoding":"raw","schema":1,"type":"blob"}'
EVENT = b'{"encoding":"json","schema":1,"type":"event"}'
Row = tuple[bytes, bytes]


def oid(kind: str, body: bytes) -> str:
    return f"{kind}:sha256:" + hashlib.sha256(kind.encode() + b"\0" + b"1\0" + body).hexdigest()


def _load(body: bytes):
    return json.loads(body, parse_int=_parse_int)


def ref(event: dict, bodies: dict[str, bytes]) -> str:
    inputs = _load(bodies[event["input_blob"]])
    for name in (event.get("input_parts") or {}).values():
        inputs.update(_load(bodies[name]))
    parents = [_load(bodies[p])["legacy_step_id"] for p in event["parent_ids"]]
    payload = {
        "error": event.get("error") or {},
        "inputs": inputs,
        "kind": event["kind"],
        "model_info": event.get("model", ""),
        "outputs": _load(bodies[event["output_blob"]]) or {},
        "parent_ids": parents,
        "tool_info": event.get("tool") or {},
    }
    return hashlib.sha256(canonical_v2(payload)).hexdigest()


class Objects:
    """Objects in table order, each event with the legacy id its content derives."""

    def __init__(self) -> None:
        self.rows: list[Row] = []
        self.bodies: dict[str, bytes] = {}

    def add(self, desc: bytes, kind: str, body: bytes) -> str:
        name = oid(kind, body)
        if name not in self.bodies:
            self.bodies[name] = body
            self.rows.append((desc, body))
        return name

    def filler(self, size: int) -> None:
        """Output that gives the byte meter (8 x the output) room for every read."""
        self.add(BLOB, "blob", b"x" * size)

    def blob(self, value: object) -> str:
        return self.add(BLOB, "blob", canonical_json(value))

    def event(self, inputs: str, outputs: str, kind: str = "k", **more) -> str:
        event = {"input_blob": inputs, "kind": kind, "output_blob": outputs, "parent_ids": []}
        event.update(more)
        event["legacy_step_id"] = ref(event, self.bodies)
        return self.add(EVENT, "event", canonical_json(event))


def merges() -> list[Row]:
    """Prompt parts merged into inputs of every key order, spelling and size."""
    o, rng = Objects(), random.Random(7)
    wide = {"\U0001f600": 1, "\uffee": 0.5, "é\n\x7f": [1e21, 1e-7, True, None, {}]}
    bases = [
        {}, {"a": 1}, {"z": 1.5}, {"j": "é"}, {"a": 1, "k": [], "t": 2, "zz": 3}, wide,
        {**wide, "a": "x"}, {"s": "é" * 400_000}, {"a": 0.5, "u": [0.25, -3]},
        {"m": [1e20, 123456789012345680000.0]},
    ]  # fmt: skip
    parts = {
        "instructions": [o.blob({"instructions": v}) for v in ("be brief", "é" * 300_000)],
        "system": [o.blob({"system": v}) for v in ([{"text": "ü"}], 0.1)],
        "tools": [o.blob({"tools": v}) for v in ([], [{"name": "sh", "n": 1e-5}])],
    }
    parent: list[str] = []
    for n, base in enumerate([*bases, *bases]):
        inputs, outputs = o.blob(base), o.blob(rng.choice(bases))
        for mask in range(8):
            chosen = [k for i, k in enumerate(parts) if mask >> i & 1]
            more: dict = {"parent_ids": parent[-(mask % 3) :] if mask % 3 else []}
            if chosen:
                more["input_parts"] = {k: rng.choice(parts[k]) for k in chosen}
            if mask % 2:
                more |= {"model": "é-1", "tool": {"name": "t", "x": 1.25}, "error": None}
            parent.append(o.event(inputs, outputs, f"k{n}.{mask}", **more))
    o.filler(32 << 20)
    return o.rows


def dense(blobs: int, tokens: int = 1_000_000) -> list[Row]:
    """Events that each read a different blob of about *tokens* structural tokens."""
    o = Objects()
    out = o.blob({})
    for i in range(blobs):
        o.event(o.blob({"a": [i] + [0] * (tokens - 4)}), out)
    return o.rows


def shared(events: int) -> list[Row]:
    """Many events that all read one blob."""
    o = Objects()
    blob = o.blob({"a": [0] * 5_000, "s": "x" * 20_000})
    out = o.blob({})
    for i in range(events):
        o.event(blob, out, f"k{i}")
    o.filler(8 << 20)
    return o.rows


def self_derived(rows: list[Row]) -> bytes:
    """The pack of *rows* with every legacy id derived, whatever the writer's own meter says."""
    legacy = _hec.OPENTINE.fields[1]
    real = legacy.render

    def carried(ctx) -> bytes:
        for desc, body in rows:
            at = body.find(b'"legacy_step_id":"') + 18
            if desc == EVENT and body[:at] + body[at + 64 :] == ctx.body:
                return body[at : at + 64]
        raise AssertionError("no such event")

    legacy.render = carried
    try:
        return _hec.encode(rows, _hec.OPENTINE, codec=_backend.ZLIB, level=9, verify=False)
    finally:
        legacy.render = real


def holes(count: int) -> bytes:
    """Blobs made of *count* references to one 4-byte unit."""
    per, streams = 1 << 20, dict.fromkeys(STREAMS, b"")
    sizes = [per] * (count // per) + ([count % per] if count % per else [])
    n = len(sizes)
    literal = sum(range(n))  # object i ends in i literal bytes, so all of them differ
    streams["head"] = uv(n) + uv(4 * count + literal) + uv(1) + uv(len(BLOB)) + BLOB
    streams["type"], streams["litlen"] = b"\0" * n, bytes(range(n))
    streams["nholes"] = b"".join(map(uv, sizes))
    streams["gap"], streams["code"] = b"\0" * count, b"\0" + b"\1" * (count - 1)
    streams["arg"], streams["unit"] = b"\4" + b"\1" * (count - 1), b"abcd"
    streams["lit0"] = b"b" * literal
    return _container.write(streams, b"opentine-1", _backend.ZLIB, 9)


def redeclare(pack: bytes, total: int) -> bytes:
    """*pack* with another declared output size."""
    streams = _container.read(pack, b"opentine-1", _hec.Limits())
    head = _hec._core.Reader(streams["head"], "head")
    n, _ = head.uv(), head.uv()
    streams["head"] = uv(n) + uv(total) + streams["head"][head.p :]
    return _container.write(streams, b"opentine-1", _backend.ZLIB, 9)


def answer(pack: bytes) -> dict:
    try:
        got = _hec.decode(pack, _hec.OPENTINE, _hec.ANY, _hec.Limits(max_output_bytes=1 << 27))
    except _hec.HecError as exc:
        return {"code": exc.code}
    return {"ids": hashlib.sha256(b"".join(o.id for o in got.objects)).hexdigest()}


def cases() -> dict[str, bytes]:
    return {
        "merged-prompt-parts": self_derived(merges()),
        "one-blob-many-events": self_derived(shared(300)),
        "one-blob-many-events-over-declared": redeclare(self_derived(shared(300)), 1 << 26),
        "tokens-under-the-fixed-part": self_derived(dense(4)),
        "tokens-over-the-meter": self_derived(dense(6)),
        "holes-at-the-fixed-part": holes(1 << 22),
        "holes-over-the-meter": holes((1 << 22) + 40 * 32 * 1024),
    }


def main() -> None:
    packs = cases()
    out = [{"name": k, "pack": base64.b64encode(v).decode(), **answer(v)} for k, v in packs.items()]
    PATH.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
