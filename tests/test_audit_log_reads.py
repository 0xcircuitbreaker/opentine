"""Reading the server's transparency log costs the same however long the log is."""

from __future__ import annotations

import io
import json
from pathlib import Path
from urllib.parse import urlencode

import pytest

from opentine.remote import Identity, LocalKeyProvider, StaticTokenIdentityProvider, server
from opentine.remote import _audit_tlog_index as log_index
from opentine.repository import _tlog, _tlog_note, _tlog_receipt


@pytest.fixture
def app(tmp_path):
    tokens = {"a": Identity("ann", "acme", ("reader",)), "b": Identity("bo", "other", ("reader",))}
    app = server.reference_app(tmp_path / "remote", keys=LocalKeyProvider(b"k" * 32),
                               identities=StaticTokenIdentityProvider(tokens))  # fmt: skip
    _write(app, [_row("acme", "heads/main", "one"), _row("other", "heads/main", "two")])
    return app


def _root(app) -> Path:
    return Path(str(app.service.audit.path) + ".tlog")


def _row(tenant, name=None, new=None, outcome="ok") -> bytes:
    body = {"action": "update_ref" if name else "fetch", "outcome": outcome, "tenant": tenant}
    return json.dumps({**body, **({"name": name, "new": new} if name else {})}).encode()


def _write(app, entries: list[bytes]) -> None:
    """Make the log hold exactly *entries*, as a server that appended each would."""
    root = _root(app)
    from opentine.remote._audit_tlog import origin

    name = origin(root)
    _tlog.write_tiles(root, entries, 0)
    tree = _tlog.merkle_root([_tlog.leaf_hash(entry) for entry in entries])
    note = _tlog_note.sign_checkpoint(_tlog_note._signer(root, name), name, len(entries), tree)
    (root / "checkpoint").write_bytes(note)


def _get(app, path, token="a", **query):
    environ = {"CONTENT_LENGTH": "0", "PATH_INFO": "/v1/tenants/" + path, "REQUEST_METHOD": "GET",
               "QUERY_STRING": urlencode(query), "REMOTE_ADDR": "10.0.0.1",
               "HTTP_AUTHORIZATION": f"Bearer {token}", "wsgi.input": io.BytesIO()}  # fmt: skip
    seen: list = []
    out = b"".join(app(environ, lambda status, _headers: seen.append(status)))
    return int(seen[0].split()[0]), json.loads(out)


def _entries(count: int) -> list[bytes]:
    mine = [_row("acme", "heads/main", "one"), _row("acme", "heads/main", "two", "denied")]
    return [*mine, *(_row("other", f"heads/{n}", "x") for n in range(count - 3)), _row("acme")]


def test_reads_do_not_grow_with_the_log(app, monkeypatch):
    read: list[str] = []
    real = _tlog._read
    monkeypatch.setattr(_tlog, "_read", lambda root, rel: (read.append(rel), real(root, rel))[1])

    def cost(path, **query) -> int:
        _get(app, path, **query)  # the first read after an append takes up the new entries
        read.clear()
        assert _get(app, path, **query)[0] == 200
        return len(read)

    costs = []
    for count in (600, 3000):
        _write(app, _entries(count))
        costs.append((cost("acme/log/entries", limit=2),
                      cost("acme/transparency/receipt", name="heads/main", new="one")))  # fmt: skip
    assert costs[0] == costs[1] and max(costs[1]) <= 6


def test_only_new_entries_are_taken_up(app, monkeypatch):
    _write(app, _entries(1000))
    _get(app, "acme/log/entries")
    hashed: list[bytes] = []
    real = log_index.leaf_hash
    monkeypatch.setattr(log_index, "leaf_hash", lambda raw: (hashed.append(raw), real(raw))[1])
    _write(app, [*_entries(1000), _row("other", "heads/late", "x")])
    with log_index.opened(_root(app)) as log:
        assert log.size == 1001
        assert log.newest("other", "heads/late", "x") == 1000
    assert len(hashed) == 1


def test_pages_hold_only_the_tenants_entries_in_order(app):
    rows = [_row("acme" if n % 3 == 0 else "other", f"heads/{n}", "x") for n in range(700)]
    _write(app, rows)
    seen, cursor = [], None
    while True:
        query = {"limit": 100, **({"cursor": cursor} if cursor else {})}
        status, page = _get(app, "acme/log/entries", **query)
        assert status == 200 and page["size"] == 700
        seen += [(item["index"], item["entry"].encode()) for item in page["items"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert seen == [(n, rows[n]) for n in range(0, 700, 3)]
    assert _get(app, "acme/log/entries", cursor="bm90IGFuIGluZGV4")[0] == 400


def test_a_receipt_names_the_newest_accepted_move_of_the_callers_tenant(app):
    moved = _row("acme", "heads/main", "one")
    lost = _row("acme", "heads/main", "one", "conflict")
    _write(app, [moved, moved, lost, _row("other", "heads/x", "two")])
    status, receipt = _get(app, "acme/transparency/receipt", name="heads/main", new="one")
    assert status == 200 and receipt["index"] == 1 and _tlog_receipt.verify(receipt)["size"] == 4
    assert _get(app, "acme/transparency/receipt", name="heads/x", new="two")[0] == 404


@pytest.mark.parametrize("damage", ["missing", "garbage", "another log"])
def test_an_index_that_is_missing_damaged_or_of_another_log_is_built_again(app, damage):
    _write(app, _entries(300))
    expected = _get(app, "acme/log/entries")
    index = _root(app).with_name(_root(app).name + "-index")
    if damage == "missing":  # as on a server from an older release
        index.unlink()
    elif damage == "garbage":
        index.write_bytes(b"not a database" * 100)
    else:
        _write(app, [_row("acme", "heads/else", "x")] * 300)
        _get(app, "acme/log/entries")
        _write(app, _entries(300))
    assert _get(app, "acme/log/entries") == expected


def test_a_changed_entry_is_refused(app):
    _write(app, _entries(300))
    assert _get(app, "acme/log/entries")[0] == 200
    bundle = _root(app) / "tile" / "entries" / "000"
    bundle.write_bytes(bundle.read_bytes().replace(b'"one"', b'"two"', 1))
    assert _get(app, "acme/log/entries")[0] == 400
    assert _get(app, "acme/transparency/receipt", name="heads/main", new="one")[0] == 400


def test_entries_that_do_not_match_the_checkpoint_are_never_indexed(app):
    _write(app, _entries(300))
    bundle = _root(app) / "tile" / "entries" / "000"
    bundle.write_bytes(bundle.read_bytes().replace(b'"one"', b'"two"', 1))
    assert _get(app, "acme/log/entries")[0] == 400
