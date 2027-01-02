"""What recording and reading a large import costs in packs and block reads."""

from __future__ import annotations

import pytest

from opentine.commands.stats_collect import collect
from opentine.repository import Repo, _autopack, _link_cache, _packs
from opentine.repository._autopack_hold import packed_once
from opentine.trace import Recorder, TraceEvent


@pytest.fixture(autouse=True)
def compressed(monkeypatch):
    monkeypatch.setenv("OPENTINE_COMPRESS", "1")  # a plain repository has no packs


def _record(repo, name, steps=4):
    recorder = Recorder.start(repo, ref=f"heads/{name}", capture=False)
    events = [
        TraceEvent(
            "model",
            1.0,
            outputs={"text": f"{name}-{n}"},
            span_id=f"s{n}",
            trace_id=name,
        )
        for n in range(steps)
    ]
    recorder.import_events(events)
    return recorder.finalize()


def _packs_in(repo):
    return len(list((repo.path / "packs").glob("*.tpk")))


def test_a_command_that_records_many_runs_packs_once_at_its_end(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENTINE_AUTO_PACK", "10")
    repo, folds = Repo.init(tmp_path), []
    real = _autopack._pack
    monkeypatch.setattr(_autopack, "_pack", lambda *a: folds.append(1) or real(*a))
    with packed_once(repo), packed_once(repo):
        runs = [_record(repo, f"r{n}") for n in range(12)]
        assert folds == []
    assert folds == [1] and _packs_in(repo) >= 1
    assert not list(repo.path.glob("objects/event/*/*"))  # its own objects, however young
    assert {len(Repo.open(tmp_path).load_run(run).steps) for run in runs} == {4}
    _record(repo, "after")  # packing is on again


def test_a_held_repository_packs_again_after_an_error(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENTINE_AUTO_PACK", "7")
    repo = Repo.init(tmp_path)
    with pytest.raises(RuntimeError), packed_once(repo):
        assert _autopack.threshold(repo) is None
        raise RuntimeError
    assert _autopack.threshold(repo) == 7


@pytest.fixture
def many_blocks(tmp_path, monkeypatch):
    """A repository of several packs, and a list of the blocks read from them."""
    monkeypatch.setenv("OPENTINE_AUTO_PACK", "off")
    repo = Repo.init(tmp_path)
    for number in range(12):
        _record(repo, f"r{number}", 6)
    _record(repo, "loose")
    assert _packs_in(repo) >= 8
    _link_cache.cache_path(repo.path).unlink(missing_ok=True)
    inflated: list[tuple[str, int]] = []
    real = _packs.PackSet.block

    def block(self, digest, number):
        if (digest, number) not in self._recent:
            inflated.append((digest, number))
        while len(self._recent) > 1:  # as if the repository held far more blocks than it keeps
            self._recent.popitem(last=False)
        return real(self, digest, number)

    monkeypatch.setattr(_packs.PackSet, "block", block)
    return tmp_path, inflated


def test_the_first_read_of_every_link_takes_each_block_once(many_blocks):
    path, inflated = many_blocks
    cache = _link_cache.load(Repo.open(path))
    assert inflated and len(inflated) == len(set(inflated))
    inflated.clear()
    again = _link_cache.load(Repo.open(path))
    assert again.links == cache.links and inflated == []  # kept


def test_stats_read_runs_and_events_in_block_order(many_blocks):
    path, inflated = many_blocks
    _link_cache.load(Repo.open(path))
    inflated.clear()
    assert len(collect(Repo.open(path))["runs"]) == 13
    assert len(inflated) <= 2 * len(set(inflated))


def test_an_interrupted_first_read_keeps_what_it_read(many_blocks, monkeypatch):
    path, _ = many_blocks
    monkeypatch.setattr(_link_cache, "CHUNK", 10)
    real = _link_cache.in_chunks

    def stops(*args):
        yield next(iter(real(*args)))
        raise KeyboardInterrupt

    monkeypatch.setattr(_link_cache, "in_chunks", stops)
    with pytest.raises(KeyboardInterrupt):
        _link_cache.load(Repo.open(path))
    read = []
    monkeypatch.setattr(
        _link_cache, "in_chunks", lambda fn, repo, oids, workers: read.append(oids) or []
    )
    _link_cache.load(Repo.open(path))
    left = set(Repo.open(path).iter_oids()) - set(read[0])
    assert len(left) >= 10  # the first chunk was not read again
