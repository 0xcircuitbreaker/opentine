"""Random objects, and one change to a JSON value or a byte string."""

from __future__ import annotations

import json
import random

from opentine.kernel import KernelError, ObjectEnvelope, canonical_json

ODD = [
    1, 0, -1, 1.5, 1e21, 1e-7, 123456789012345680000.0, 2**53 - 1, True, None, "", "é", "\u2028",
    "\ufeff", "\U0001f600x", "\x7f", [], {}, [[]], {"a": [1]}, "\ue000", 'b"\\',
]  # fmt: skip
#: Spellings a JSON writer would not choose.
TOKENS = ["1.0", "-0", "1e2", "01", "NaN", "Infinity", "9007199254740993", '"\\u0041"',
          '"\\ud800"', " 1", "tru", "{", '{"a":1,"a":2}', "1E400"]  # fmt: skip
_ZERO, _F = "0" * 64, "f" * 64


def objects(rng: random.Random) -> list[tuple[str, bytes]]:
    """``(id, bytes)`` of a few blobs, events and runs that refer to each other, sorted."""
    made, blobs, events = [], [], []
    for _ in range(rng.randint(0, 4)):
        value = canonical_json({"q": rng.choice(ODD), "n": rng.random()})
        body = rng.choice([b"", b"x" * rng.randint(0, 60), value, b"TINEZ1\0a", rng.randbytes(9)])
        made.append(ObjectEnvelope.create("blob", body, rng.choice([1, 1, 3])))
        blobs.append(made[-1].oid)
    for _ in range(rng.randint(0, 4)):
        event = {"kind": "model", "parent_ids": events[-1:], "x": rng.choice(ODD),
                 "n": rng.random()}  # fmt: skip
        if rng.random() < 0.5:
            event |= {"actor": "", "attributes": {}, "billing": {}, "causal_ids": [], "cost": 0,
                      "duration": 0, "usage": {}}  # fmt: skip
        if blobs and rng.random() < 0.6:
            event["input_blob"] = rng.choice(blobs)
        made.append(ObjectEnvelope.create("event", event))
        events.append(made[-1].oid)
    for i in range(rng.randint(0, 3)):
        run = {"events": events[: rng.randint(0, len(events))], "i": i, "k": rng.choice(ODD)}
        made.append(ObjectEnvelope.create("run", {"session_id": "s", **run}))
    return sorted({o.oid: o.encode() for o in made}.items())


def change_bytes(rng: random.Random, data: bytes) -> bytes:
    """One small edit."""
    if not data:
        return rng.randbytes(1)
    buf, at, roll = bytearray(data), rng.randrange(len(data)), rng.random()
    if roll < 0.4:
        buf[at] ^= 1 << rng.randrange(8)
    elif roll < 0.6:
        buf[at] = rng.choice([0, 1, 2, 3, 4, 5, 6, 127, 128, 255])
    elif roll < 0.75:
        del buf[at]
    elif roll < 0.9:
        buf.insert(at, rng.choice([0, 1, 4, 5, 6, 128, buf[at]]))
    else:
        buf[at:at] = buf[at : at + rng.randint(1, 8)]
    return bytes(buf)


def _other(rng: random.Random, old: object) -> object:
    if type(old) is int:
        return rng.choice([old + 1, old - 1, 0, True, old + 0.5, 2**53 - 1, 2**62, -1, None,
                           str(old)])  # fmt: skip
    if isinstance(old, str):
        return rng.choice([old[:-1], old + "\n", old.upper(), "", None, f"run:sha256:{_ZERO}",
                           f"blob:sha256:{_ZERO}"])  # fmt: skip
    if isinstance(old, list):
        more = [old[:1], [None], [f"event:sha256:{_F}"], [[0, 0]], [[0, 0, 0]]]
        return rng.choice([old[::-1], old[1:], [], None, *(old + tail for tail in more)])
    return rng.choice(ODD)


def change_json(rng: random.Random, data: bytes) -> bytes:
    """One node of a JSON document replaced; the result is canonical but for one spelling."""
    value = json.loads(data)
    if rng.random() < 0.25 and isinstance(value, dict) and value:
        value[rng.choice(sorted(value))] = "@@"
        return canonical_json(value).replace(b'"@@"', rng.choice(TOKENS).encode())
    places, queue = [], [value]
    while queue:
        node = queue.pop()
        for key in range(min(len(node), 20)) if isinstance(node, list) else sorted(node):
            places.append((node, key))
            if isinstance(node[key], (list, dict)):
                queue.append(node[key])
    if not places:
        return data
    node, key = rng.choice(places)
    node[key] = _other(rng, node[key])
    try:
        return canonical_json(value)
    except KernelError:
        return data


def cut(rng: random.Random, data: bytes, count: int) -> list[bytes]:
    """*data* in up to ``count + 1`` pieces."""
    if not data:
        return []
    marks = sorted({rng.randrange(1, len(data)) for _ in range(count)} if len(data) > 1 else ())
    return [data[i:j] for i, j in zip([0, *marks], [*marks, len(data)], strict=True)]
