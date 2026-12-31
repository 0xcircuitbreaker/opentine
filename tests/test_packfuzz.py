"""The structure-aware pack fuzzer: a bounded run, its oracle, and what it found."""

from __future__ import annotations

import base64
import collections

import pytest

from opentine import _codec_long
from opentine.kernel import ObjectEnvelope
from opentine.repository import Repo, _gc, _pack5, _run_delta
from opentine.repository.pack import inspect_pack
from tests.pack_shape_cases import v3
from tests.packfuzz import __main__ as command
from tests.packfuzz import compare, cost, hec, packs

pytestmark = pytest.mark.skipif(not _codec_long.available(), reason="zstd not installed")
SEED = 1
#: Whole, and exact as a float: canonical JSON writes it without an exponent.
LARGE = 123456789012345680000.0


@pytest.mark.parametrize("part", range(4))
def test_a_bounded_run_finds_no_problem(part):
    """Every reader refuses or reads each pack within its cost; both readers if TS is built."""
    ts = compare.typescript() is None
    indexes = range(part * 200, (part + 1) * 200)
    found = compare.problems(SEED, indexes, ts=ts, cost_every=4)
    assert [(p["index"], p["why"]) for p in found] == []


def test_the_run_reaches_accepted_and_refused_packs_of_every_format():
    seen = collections.defaultdict(set)
    for index in range(300):
        name, data, _ = packs.generate(SEED, index)
        seen[name].add(compare.python_answer(data).split(" ")[0])
    assert all(seen[name] == {"ok", "refused"} for name in ("v3", "v4", "v5", "v6")), seen


def test_a_pack_depends_only_on_its_seed_and_index():
    alone = packs.generate(SEED, 41)
    for index in range(35, 41):
        packs.generate(SEED, index)
    assert packs.generate(SEED, 41) == alone != packs.generate(SEED + 1, 41)


def test_the_cost_oracle_sees_a_reader_that_does_not_meter(monkeypatch):
    many = packs.framed_v6(hec.heavy.holes(1 << 17))
    assert cost.over(many) is None
    bound = cost.work_bound(len(many))
    monkeypatch.setattr(cost, "work_bound", lambda size: bound)
    monkeypatch.setattr(cost, "METER_BASE", 1 << 40)  # the reader's own meter never stops it
    assert cost.over(many).startswith("work ")


def test_the_cost_oracle_sees_a_reader_that_holds_too_much(monkeypatch):
    many = packs.framed_v6(hec.heavy.holes(1 << 18))
    assert cost.memory(many) < cost.memory_bound(len(many))
    bound = cost.memory_bound(len(many))
    monkeypatch.setattr(cost, "METER_BASE", 1 << 40)
    assert cost.memory(many) > 2 * bound


@pytest.mark.parametrize("item", [[], 1.5, 0, "", {}])
def test_a_full_json_body_in_a_small_pack_is_within_the_cost(item):
    count = 190_000 if not isinstance(item, list | dict) else 66_000
    event = ObjectEnvelope.create("event", {"a": [item] * count})
    raw = base64.b64encode(event.encode()).decode()
    pack = v3(id=event.oid, data=raw)
    assert inspect_pack(pack, max_body=cost.BUDGET)[1] == [(event.oid, event.encode())]
    assert cost.over(pack) is None


def test_a_reader_that_disagrees_or_raises_is_reported_and_kept(tmp_path, monkeypatch, capsys):
    real = compare.python_answer
    monkeypatch.setattr(compare, "typescript", lambda: None)
    monkeypatch.setattr(compare, "typescript_answers",
                        lambda made: [*map(real, made[:-1]), "ok other"])  # fmt: skip
    argv = ["--count", "5", "--cost-every", "9", "--crashes", str(tmp_path)]
    assert command.main(argv) == 1
    (kept,) = (tmp_path / "pack").glob("*.bin")
    assert kept.read_bytes() == packs.generate(SEED, 4).data
    assert "index 4" in capsys.readouterr().out
    monkeypatch.setattr(compare, "typescript", lambda: "not built")
    assert command.main([*argv, "--require-ts"]) == 2


def test_a_refusal_of_the_compression_is_excused_only_for_a_damaged_frame():
    for refusal in ("refused backend", "refused compression"):
        assert compare.agree("ok x", refusal, damaged=True)
        assert not compare.agree("ok x", refusal, damaged=False)
        assert not compare.agree("crash x", refusal, damaged=True)
    assert compare.agree("refused", "refused compression", damaged=False)
    assert not compare.agree("refused bad-ref", "refused limit", damaged=True)


def _event(**more) -> ObjectEnvelope:
    defaults = {"actor": "", "attributes": {}, "billing": {}, "causal_ids": [], "cost": 0,
                "duration": 0, "parent_ids": [], "usage": {}}  # fmt: skip
    return ObjectEnvelope.create("event", {"kind": "model", **defaults, **more})


def test_an_event_with_a_large_whole_float_is_packed():
    event = _event(size=LARGE)
    assert _run_delta.slim_event(event.encode()) is None
    rows = [(event.oid, event.encode())]
    assert inspect_pack(_pack5.build(rows, [], slim=True))[1] == rows


def test_a_run_that_adds_a_large_whole_float_is_stored_whole():
    first = ObjectEnvelope.create("run", {"session_id": "s", "text": "x" * 500})
    second = ObjectEnvelope.create("run", {"session_id": "s", "text": "x" * 500, "n": LARGE})
    assert _run_delta.run_delta(second.encode(), first.encode()) is None


def test_gc_packs_a_repository_that_holds_a_large_whole_float(tmp_path):
    repo = Repo.init(tmp_path)
    oid = repo.put("event", _event(size=LARGE).payload())
    _gc.gc(repo, upgrade=True)  # storage version 3 keeps an event without its defaults
    assert repo.get(oid).payload()["size"] == LARGE
