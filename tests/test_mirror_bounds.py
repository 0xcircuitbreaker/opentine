"""Whatever an upstream holds, its search index stays small and the other mirrors go on."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import closing

import pytest

from opentine.remote import _mirror_poll, _mirror_search, _mirror_store, _mirror_walk
from tests._mirror_fixture import UPSTREAM, call, fixture_repo, git, make_app, put_project

MIRROR = "/v1/tenants/acme/project/mirror"


def _blob(repo, data: bytes) -> str:
    return git(repo, "hash-object", "-w", "--stdin", data=data)


def _tree(repo, *rows: tuple[str, str, str]) -> str:
    listing = "".join(f"{mode} {'tree' if mode == '040000' else 'blob'} {oid}\t{name}\n"
                      for mode, oid, name in rows)  # fmt: skip
    return git(repo, "mktree", data=listing.encode())


@pytest.fixture
def upstream(tmp_path):
    path = tmp_path / "upstream"
    path.mkdir()
    git(path, "init", "-q", "--bare", "-b", "main")
    return path


def _commit(repo, tree: str) -> None:
    git(repo, "update-ref", "refs/heads/main", git(repo, "commit-tree", tree, "-m", "x"))


def _nested(repo, depth: int) -> str:
    tree = _tree(repo, ("100644", _blob(repo, b"deep words"), "leaf.txt"))
    for _ in range(depth):
        tree = _tree(repo, ("040000", tree, "d"))
    return tree


def _link(app, path):
    return call(app, "PUT", MIRROR, {"url": path.as_uri()})


def _index(app):
    return _mirror_store.directory(app.service.objects.root, "acme") / "search.sqlite3"


def _hits(app, words: str, limit: int = 50) -> list[dict]:
    reply = call(app, "GET", "/v1/tenants/acme/project/code/search",
                 query=f"q={words}&limit={limit}")  # fmt: skip
    assert reply.status == 200, reply.body
    return reply.json()["hits"]


def test_one_text_under_many_names_is_indexed_once(tmp_path, upstream):
    text = b"alpha beta gamma delta\n" * 4000
    many = _blob(upstream, text)
    rows = [("100644", many, f"f{n:03d}") for n in range(300)]
    rows.append(("100644", _blob(upstream, b"epsilon\n"), "other.txt"))
    _commit(upstream, _tree(upstream, *rows))
    app = make_app(tmp_path)
    put_project(app)
    assert _link(app, upstream).status == 200
    assert _index(app).stat().st_size < 20 * len(text)
    with closing(sqlite3.connect(_index(app))) as db:
        assert db.execute("SELECT COUNT(*) FROM files").fetchone() == (2,)
        assert db.execute("SELECT COUNT(*) FROM names").fetchone() == (301,)
    found = _hits(app, "alpha")
    assert [hit["path"] for hit in found] == [f"f{n:03d}" for n in range(50)]
    assert found[0]["snippet"] == "alpha beta gamma delta" and found[0]["line"] == 1
    assert [hit["path"] for hit in _hits(app, "epsilon")] == ["other.txt"]


def test_the_indexed_text_has_a_total_limit(tmp_path, upstream, monkeypatch):
    monkeypatch.setattr(_mirror_search, "MAX_TEXT_BYTES", 2500)
    rows = [("100644", _blob(upstream, b"word %d " % n * 100), f"f{n}") for n in range(9)]
    _commit(upstream, _tree(upstream, *rows))
    app = make_app(tmp_path)
    put_project(app)
    assert _link(app, upstream).status == 200
    with closing(sqlite3.connect(_index(app))) as db:
        count, size = db.execute("SELECT COUNT(*), SUM(LENGTH(body)) FROM files").fetchone()
    assert 0 < count < 9 and size <= 2500


def test_the_index_counts_towards_the_mirrors_size_limit(tmp_path, upstream):
    rows = [("100644", _blob(upstream, b"word%d " % n * 9000), f"f{n}") for n in range(9)]
    _commit(upstream, _tree(upstream, *rows))
    app = make_app(tmp_path, max_repo_bytes=250_000)
    put_project(app)
    assert _link(app, upstream).status == 200
    place = _index(app).parent
    assert sum(p.stat().st_size for p in place.rglob("*") if p.is_file()) < 300_000


@pytest.mark.parametrize("depth", [3, 150])
def test_folders_nested_past_the_depth_limit_are_left_out(tmp_path, upstream, depth):
    top = ("100644", _blob(upstream, b"top words"), "top.txt")
    _commit(upstream, _tree(upstream, ("040000", _nested(upstream, depth), "d"), top))
    app = make_app(tmp_path)
    put_project(app)
    assert _link(app, upstream).status == 200
    found = {hit["path"] for hit in _hits(app, "words")}
    deep = "d/" * (depth + 1) + "leaf.txt"
    assert found == ({"top.txt", deep} if depth == 3 else {"top.txt"})


def test_folders_that_repeat_each_other_end_the_walk(upstream, monkeypatch):
    tree = _tree(upstream, ("100644", _blob(upstream, b""), "f"))
    for _ in range(40):  # 2**40 folders in all
        tree = _tree(upstream, ("040000", tree, "a"), ("040000", tree, "b"))
    _commit(upstream, tree)
    monkeypatch.setattr(_mirror_walk, "MAX_FOLDERS", 30)
    listed: list[str] = []
    real = _mirror_walk._entries
    monkeypatch.setattr(_mirror_walk, "_entries",
                        lambda repo, tree: (listed.append(tree), real(repo, tree))[1])  # fmt: skip
    walk = _mirror_walk.Walk(upstream, "main", max_files=5, max_file=5, max_text=500)
    assert list(walk.files()) == [] and len(listed) == 30 and not walk.late
    ticks = iter(range(0, 10_000, 25))
    walk = _mirror_walk.Walk(upstream, "main", max_files=5, max_file=5, max_text=500,
                             clock=lambda: next(ticks))  # fmt: skip
    listed.clear()
    assert list(walk.files()) == [] and len(listed) == 2 and walk.late


def test_binary_files_take_no_place_of_text_files(tmp_path, upstream, monkeypatch):
    monkeypatch.setattr(_mirror_search, "MAX_FILES", 5)
    images, texts = (
        _tree(upstream, *[("100644", _blob(upstream, data % n), f"t{n}") for n in range(count)])
        for data, count in ((b"\0%d", 40), (b"word %d", 9))
    )
    _commit(upstream, _tree(upstream, ("040000", images, "assets"), ("040000", texts, "src")))
    app = make_app(tmp_path)
    put_project(app)
    assert _link(app, upstream).status == 200
    assert {hit["path"] for hit in _hits(app, "word")} == {f"src/t{n}" for n in range(5)}


def test_the_files_looked_at_have_a_limit_of_their_own(upstream, monkeypatch):
    rows = [("100644", _blob(upstream, b"\0%d" % n), f"i{n:02d}") for n in range(40)]
    _commit(upstream, _tree(upstream, *rows, ("100644", _blob(upstream, b"word"), "z")))
    asked: list[str] = []
    real = _mirror_walk._texts
    monkeypatch.setattr(_mirror_walk, "_texts",
                        lambda repo, oids: (asked.extend(oids), real(repo, oids))[1])  # fmt: skip
    limits = {"max_files": 50, "max_file": 50, "max_text": 500}
    assert [row[1:] for row in _mirror_walk.Walk(upstream, "main", **limits).files()] == [
        ("z", "word")
    ]
    asked.clear()
    monkeypatch.setattr(_mirror_walk, "MAX_LOOKED_AT", 30)
    assert not list(_mirror_walk.Walk(upstream, "main", **limits).files()) and len(asked) == 30


def _raise(*_args, **_kwargs):
    raise RecursionError("too deep")


def test_a_failing_index_leaves_the_mirror_without_search(tmp_path, monkeypatch):
    fixture_repo(tmp_path / "up")
    app = make_app(tmp_path)
    put_project(app)
    monkeypatch.setattr(_mirror_search, "Walk", _raise)
    reply = _link(app, tmp_path / "up")
    assert reply.status == 200 and reply.json()["mirror"]["status"] == "synced"
    assert not _index(app).exists() and _hits(app, "parse_tokens") == []


def test_a_first_sync_that_fails_unexpectedly_keeps_no_link(tmp_path, monkeypatch):
    fixture_repo(tmp_path / "up")
    app = make_app(tmp_path)
    put_project(app)
    with monkeypatch.context() as patch:
        patch.setattr(_mirror_store.gitio, "refs", _raise)
        assert _link(app, tmp_path / "up").status == 500
    assert call(app, "GET", MIRROR).status == 404
    assert _link(app, tmp_path / "up").status == 200


def _linked(root, *tenants: str) -> None:
    for tenant in tenants:
        place = _mirror_store.directory(root, tenant)
        place.mkdir(parents=True)
        _mirror_store._write(place / "link.json", {"upstream": UPSTREAM})


def test_a_poll_goes_on_past_a_tenant_that_fails(tmp_path, monkeypatch):
    _linked(tmp_path, "a", "b", "c")
    limits: dict[str, int | None] = {}

    def sync(_root, tenant, _cfg, *, force, now, max_bytes):
        limits[tenant] = max_bytes
        if tenant == "a":
            raise RecursionError("too deep")

    monkeypatch.setattr(_mirror_store, "sync", sync)
    cfg = _mirror_store.config({})
    assert _mirror_poll.poll(tmp_path, cfg, 10**9, {"b": 7}.get) == ["b", "c"]
    assert limits == {"a": None, "b": 7, "c": None}


def test_the_mirror_synced_longest_ago_comes_first_and_a_bad_state_is_due(tmp_path):
    _linked(tmp_path, "a", "b", "c", "d")
    for tenant, state in (("a", {"synced_at": "2026-01-02T00:00:00Z"}),
                          ("b", {"synced_at": "2026-01-01T00:00:00Z"}),
                          ("c", {"synced_at": "never"})):  # fmt: skip
        _mirror_store._write(_mirror_store.directory(tmp_path, tenant) / "state.json", state)
    cfg = _mirror_store.config({})
    assert _mirror_poll.due(tmp_path, cfg, 2 * 10**9) == ["c", "d", "b", "a"]


def test_the_poll_thread_outlives_a_round_that_fails(tmp_path, monkeypatch):
    rounds: list[int] = []
    monkeypatch.setattr(_mirror_poll, "poll", lambda *_a, **_k: (rounds.append(1), _raise()))

    class Stop(threading.Event):
        def wait(self, _timeout=None):
            return len(rounds) == 3

    _mirror_poll.run(tmp_path, _mirror_store.config({}), Stop(), lambda _tenant: None)
    assert len(rounds) == 3


def test_an_unchanged_head_is_not_indexed_again(tmp_path, monkeypatch):
    fixture_repo(tmp_path / "up")
    app = make_app(tmp_path, min_interval_seconds=0)
    put_project(app)
    assert _link(app, tmp_path / "up").status == 200
    with monkeypatch.context() as patch:
        patch.setattr(_mirror_search, "Walk", _raise)
        assert call(app, "POST", MIRROR + "/sync").status == 200
    assert _hits(app, "parse_tokens")[0]["path"] == "src/parser.py"


def test_an_index_from_an_older_release_answers_until_the_next_sync(tmp_path):
    fixture_repo(tmp_path / "up")
    app = make_app(tmp_path, min_interval_seconds=0)
    put_project(app)
    assert _link(app, tmp_path / "up").status == 200
    expected = _hits(app, "parse_tokens")
    with closing(sqlite3.connect(_index(app))) as db:
        rows = db.execute("SELECT path, body, vec FROM files").fetchall()
        commit = db.execute("SELECT value FROM meta WHERE key = 'commit'").fetchone()
    _index(app).unlink()
    with closing(sqlite3.connect(_index(app))) as db, db:  # as 0.99.23 wrote it
        db.execute("CREATE TABLE files (path TEXT PRIMARY KEY, body TEXT, vec BLOB)")
        db.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        db.execute("INSERT INTO meta VALUES ('commit', ?)", commit)
        db.executemany("INSERT INTO files VALUES (?, ?, ?)", rows)
        db.execute("CREATE VIRTUAL TABLE fts USING fts5(path, body)")
        db.execute("INSERT INTO fts SELECT path, body FROM files")
    assert _hits(app, "parse_tokens") == expected
    assert call(app, "POST", MIRROR + "/sync").status == 200
    with closing(sqlite3.connect(_index(app))) as db:
        assert db.execute("SELECT value FROM meta WHERE key = 'format'").fetchone() == ("2",)
    assert _hits(app, "parse_tokens") == expected
