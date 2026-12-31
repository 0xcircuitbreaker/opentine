"""HEC1 bodies: a decode vector or freshly coded objects, with streams changed."""

from __future__ import annotations

import functools
import random
from pathlib import Path

from opentine import _hec
from opentine._hec import _backend, _container
from opentine._hec._core import Reader, uv
from tests import hec_work_cases as heavy
from tests.packfuzz.values import change_bytes, objects

VECTORS = Path(__file__).resolve().parents[1] / "vectors" / "tinepack6" / "packs"
GRAMMAR = b"opentine-1"
LIMITS = _hec.Limits(max_output_bytes=1 << 22)


@functools.cache
def vectors() -> list[bytes]:
    """The shipped decode vectors that read."""
    good = []
    for path in sorted(VECTORS.glob("*.hec")):
        try:
            _hec.decode(path.read_bytes(), _hec.OPENTINE, _hec.ANY, LIMITS)
        except _hec.HecError:
            continue
        good.append(path.read_bytes())
    return good


def streams_of(pack: bytes) -> dict[str, bytes]:
    return {name: bytes(data) for name, data in _container.read(pack, GRAMMAR, LIMITS).items()}


def declare(streams: dict[str, bytes], *, total=None, extra: int = 0) -> dict[str, bytes]:
    """The streams with another declared output size."""
    head = Reader(streams["head"], "head")
    count, size = head.uv(), head.uv()
    size = max(0, size + extra) if total is None else total
    return {**streams, "head": uv(count) + uv(size) + streams["head"][head.p :]}


def _write(streams: dict[str, bytes], codec: int, level: int = 1) -> bytes:
    return _container.write(streams, GRAMMAR, codec, level)


def _fit_total(streams: dict[str, bytes]) -> dict[str, bytes]:
    """Declare the size the changed streams really give, when it is near."""
    for extra in range(-70, 71):
        try:
            fitted = declare(streams, extra=extra)
            _hec.decode(_write(fitted, _backend.STORED), _hec.OPENTINE, _hec.ANY, LIMITS)
            return fitted
        except _hec.HecError as exc:
            if exc.code not in ("size-mismatch", "budget"):
                break
    return streams


def fresh(rng: random.Random) -> bytes:
    split = [_hec.opentine1.split(raw) for _, raw in objects(rng)]
    order = _hec.dependency_order(split, _hec.OPENTINE)
    return _hec.encode([split[i] for i in order], _hec.OPENTINE, level=1)


def generate(rng) -> bytes:
    """*rng* is a :class:`tests.packfuzz.packs.Rng`."""
    pack = rng.choice(vectors()) if rng.random() < 0.5 else fresh(rng)
    streams = streams_of(pack)
    for _ in range(rng.choice([0, 1, 1, 1, 2, 3])):
        name = rng.choice([s for s in streams if streams[s]] or ["head"])
        streams[name] = change_bytes(rng, streams[name])
    if rng.random() < 0.6:
        streams = _fit_total(streams)
    pack = _write(streams, rng.choice([_backend.STORED, _backend.STORED, 1, 2]))
    return rng.damage(pack) if rng.random() < 0.08 else pack


def expanding(rng: random.Random) -> bytes:
    """A small pack that asks for much more: many holes, shared inputs, a large total."""
    kind = rng.randrange(4)
    if kind == 0:
        pack = heavy.holes(rng.choice([1 << 12, 1 << 15, 1 << 17]))
    elif kind == 1:
        pack = heavy.self_derived(_sharing(rng.choice([20, 80]), rng.choice([500, 4000])))
    else:
        streams = streams_of(rng.choice(vectors()))
        if kind == 2:
            return _write({**streams, "lit0": b"\0" * (1 << 20)}, 1, 9)
        return _write(declare(streams, total=1 << 40), 1, 9)
    if rng.random() < 0.5:
        streams = dict(_container.read(pack, GRAMMAR, _hec.Limits()))
        pack = _write(declare(streams, total=rng.choice([1 << 19, 1 << 22, 1 << 26])), 1, 9)
    return pack


def _sharing(events: int, tokens: int) -> list[tuple[bytes, bytes]]:
    """Events that derive their legacy id from one blob of *tokens* tokens."""
    made = heavy.Objects()
    shared, empty = made.blob({"a": [0] * tokens}), made.blob({})
    for i in range(events):
        made.event(shared, empty, f"k{i}")
    made.filler(events * tokens // 2)
    return made.rows
