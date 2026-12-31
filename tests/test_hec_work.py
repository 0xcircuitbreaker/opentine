"""What an HEC1 decode may cost: bounded by the pack's own size, whatever it declares.

Every test counts tokens, bodies read or holes; none measures time.
"""

from __future__ import annotations

import base64
import json

import pytest

from opentine import _hec
from opentine._hec import _backend, _core, _decode_util
from opentine._hec import _strict_json as sj
from tests import hec_work_cases as cases

CASES = json.loads(cases.PATH.read_text("utf-8"))


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_each_work_case_has_its_answer(case):
    expect = {k: v for k, v in case.items() if k in ("code", "ids")}
    assert cases.answer(base64.b64decode(case["pack"])) == expect


def _reads(monkeypatch) -> list[int]:
    """The size of every body whose tokens are counted, which is before it is parsed."""
    sizes: list[int] = []
    real = sj.tokens
    monkeypatch.setattr(sj, "tokens", lambda body, cap: sizes.append(len(body)) or real(body, cap))
    return sizes


def test_a_blob_many_events_cite_is_parsed_once(monkeypatch):
    rows = cases.shared(120)
    pack = cases.self_derived(rows)
    reads = _reads(monkeypatch)
    got = _hec.decode(pack, _hec.OPENTINE, _hec.ANY)
    assert [o.body for o in got.objects] == [body for _, body in rows]
    assert reads.count(len(rows[0][1])) == 1
    assert len(reads) == 120 + 2  # each event, the shared input and the empty output


def test_a_non_ascii_blob_is_parsed_once_while_its_form_fits(monkeypatch):
    def reads_of(size: int) -> int:
        o = cases.Objects()
        blob, out = o.blob({"s": "é" * size}), o.blob({})
        for i in range(5):
            o.event(blob, out, f"k{i}")
        o.filler(8 << 20)
        pack = cases.self_derived(o.rows)
        with monkeypatch.context() as patch:
            reads = _reads(patch)
            _hec.decode(pack, _hec.OPENTINE, _hec.ANY)
        return reads.count(len(o.rows[0][1]))

    fits = (_core.FORM_MAX - len('{"s":""}')) // 6
    assert reads_of(fits) == 1
    assert reads_of(fits + 1) == 5


def test_parsing_is_bounded_by_the_pack_not_by_the_declared_output(monkeypatch):
    monkeypatch.setattr("opentine._hec._decode.TOKEN_BASE", 10_000)
    parsed: list[int] = []
    real = _decode_util.Ctx.parse

    def parse(self, n: int) -> None:
        real(self, n)
        parsed.append(n)

    monkeypatch.setattr(_decode_util.Ctx, "parse", parse)
    small = cases.self_derived(cases.dense(40, tokens=20_000))
    limits = _hec.Limits(max_output_bytes=1 << 30)
    for pack in (small, cases.redeclare(small, 1 << 30)):
        parsed.clear()
        with pytest.raises(_hec.HecError) as err:
            _hec.decode(pack, _hec.OPENTINE, _hec.ANY, limits)
        assert err.value.code == "limit"
        assert 0 < sum(parsed) <= 10_000 + _core.WORK_PER_INPUT_BYTE * len(pack)


def test_the_writer_leaves_literal_what_a_reader_would_refuse(monkeypatch):
    monkeypatch.setattr(_decode_util.Ctx.__init__, "__defaults__", (None, 50_000))
    monkeypatch.setattr("opentine._hec._decode.TOKEN_BASE", 50_000)
    monkeypatch.setattr("opentine._hec._decode.WORK_PER_INPUT_BYTE", 0)
    rows = cases.dense(5, tokens=20_000)
    # verify=True: the pack is decoded again and compared
    pack = _hec.encode(
        rows, _hec.OPENTINE, codec=_backend.ZLIB, level=6
    )  # verify=True: decoded again and compared
    streams = _hec._container.read(pack, b"opentine-1", _hec.Limits())
    assert streams["code"].count(bytes([_core.C_FIELD0 + 1])) == 2
    assert len(streams["opaque"]) == 3 * 32


def test_a_writer_stops_trying_derivations_that_fail(monkeypatch):
    monkeypatch.setattr("opentine._hec._encode.TOKEN_BASE", 1_000)
    o = cases.Objects()
    blob, out = o.blob({"a": [0] * 900}), o.blob({})
    for i in range(50):
        event = {"input_blob": blob, "kind": f"k{i}", "legacy_step_id": "ab" * 32}
        body = cases.canonical_json({**event, "output_blob": out, "parent_ids": []})
        o.add(cases.EVENT, "event", body)
    reads = _reads(monkeypatch)
    _hec.encode(o.rows, _hec.OPENTINE, codec=_backend.STORED, verify=False)
    assert reads.count(len(o.rows[0][1])) <= 3


@pytest.mark.parametrize(
    "body, cap, want",
    [
        (b'{"a":[1,2]}', 99, 6),
        (b'"[{,:]}" , "\\\\" , "\\"[" ]', 99, 3),
        (b'"unterminated [[[', 99, 0),
        (b'"\\', 99, 0),
        (b"[" * 513, 9999, -1),
        (b"[,,,", 3, -1),
        (b"[,,,\0", 3, -1),
        (b"[,\0,,", 3, 0),
        (b'"\\\0"[', 3, 0),
    ],
)
def test_structural_tokens(body, cap, want):
    assert sj.tokens(body, cap) == want
