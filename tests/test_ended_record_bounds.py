"""Revoked and expired tokens and share links are kept in a bounded number per tenant."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing

import pytest

from opentine.remote import _shares, _state_file, _token_store
from opentine.remote._shares import ShareStore
from opentine.remote._token_store import TokenStore
from opentine.remote.security import AuthenticationError

RUN = "run:sha256:" + "1" * 64


def _tokens(tmp_path, clock) -> TokenStore:
    return TokenStore.at(tmp_path, now=lambda: clock[0])


def test_a_tenant_keeps_its_newest_ended_tokens(tmp_path, monkeypatch):
    monkeypatch.setattr(_token_store, "MAX_ENDED_PER_TENANT", 3)
    clock = [1000.0]
    store = _tokens(tmp_path, clock)
    live_secret, live = store.mint("acme", "read", ["*"], label="live")
    store.revoke(store.mint("other", "read", ["*"], label="other")[1]["id"])
    gone = []
    for _ in range(8):
        clock[0] += 1
        secret, record = store.mint("acme", "read", ["*"])
        store.revoke(record["id"])
        gone.append((secret, record["id"]))
    store.mint("acme", "read", ["*"])
    listed = [row["id"] for row in store.list("acme") if row["state"] == "revoked"]
    assert listed == [token_id for _, token_id in gone[-3:]]
    assert store.identity(live_secret).tenant == "acme" and live["id"] not in listed
    assert store.identity(gone[0][0]) is None  # unknown now, so refused like any other bearer
    with pytest.raises(AuthenticationError):
        store.identity(gone[-1][0])
    assert len(store.list("other")) == 1


def test_expired_tokens_count_by_when_they_ended(tmp_path, monkeypatch):
    monkeypatch.setattr(_token_store, "MAX_ENDED_PER_TENANT", 1)
    clock = [1000.0]
    store = _tokens(tmp_path, clock)
    late = store.mint("acme", "read", ["*"], ttl=500)[1]["id"]
    early = store.mint("acme", "read", ["*"], ttl=900)[1]["id"]
    clock[0] += 100
    store.revoke(early)
    clock[0] += 1000
    store.mint("acme", "read", ["*"])
    assert [row["id"] for row in store.list("acme")][0] == late
    assert len(store.list("acme")) == 2


def test_a_token_database_without_the_index_still_opens(tmp_path):
    store = TokenStore.at(tmp_path)
    secret, _ = store.mint("acme", "read", ["*"])
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("DROP INDEX tokens_by_tenant")
    again = TokenStore.at(tmp_path)
    assert again.identity(secret).tenant == "acme"
    with closing(sqlite3.connect(store.path)) as db:
        plan = db.execute("EXPLAIN QUERY PLAN SELECT * FROM tokens WHERE tenant = 'a'").fetchall()
    assert "tokens_by_tenant" in str(plan)


def test_a_tenant_keeps_its_newest_ended_shares(tmp_path, monkeypatch):
    monkeypatch.setattr(_shares, "MAX_ENDED_PER_TENANT", 3)
    clock = [1000]
    store = ShareStore(tmp_path / "shares.json", clock=lambda: clock[0])
    live, _ = store.create("acme", RUN, "ann")
    other = store.create("other", RUN, "bo")[1]["id"]
    store.revoke("other", other)
    gone = []
    for _ in range(8):
        clock[0] += 1
        gone.append(store.create("acme", RUN, "ann")[1]["id"])
        store.revoke("acme", gone[-1])
    store.create("acme", RUN, "ann")
    ended = [row["id"] for row in store.list("acme") if row["state"] == "revoked"]
    assert ended == gone[-3:]
    assert store.resolve(live)["tenant"] == "acme" and len(store.list("other")) == 1


def test_many_ended_shares_from_an_older_release_load_and_go_at_the_next_share(tmp_path):
    path = tmp_path / "shares.json"
    row = {"tenant": "acme", "run": RUN, "scope": "read", "created_by": "ann", "created": 1,
           "expires": 9000, "revoked": True}  # fmt: skip
    path.write_text(json.dumps([{**row, "id": f"{n:x}", "digest": f"{n:x}"} for n in range(500)]))
    store = ShareStore(path, clock=lambda: 1000)
    assert len(store.list("acme")) == 500
    token, _ = store.create("acme", RUN, "ann")
    assert len(store.list("acme")) == _shares.MAX_ENDED_PER_TENANT + 1 and store.resolve(token)


def test_a_share_lookup_does_not_read_the_file_again(tmp_path, monkeypatch):
    store = ShareStore(tmp_path / "shares.json", clock=lambda: 1000)
    token, _ = store.create("acme", RUN, "ann")
    read: list[int] = []
    real = _state_file.StateFile.fresh
    monkeypatch.setattr(
        _state_file.StateFile, "fresh", lambda self: (read.append(1), real(self))[1]
    )
    assert all(store.resolve(token) for _ in range(20))
    assert store.resolve(_shares.PREFIX + "A" * 43) is None
    assert len(read) == 1
    share_id = store.list("acme")[0]["id"]
    store.revoke("acme", share_id)
    assert store.resolve(token) is None
