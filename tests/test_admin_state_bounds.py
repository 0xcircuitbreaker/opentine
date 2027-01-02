"""The admin surface's shared state stays small, and a large one costs a request nothing."""

from __future__ import annotations

import io
import json

import pytest

from opentine.remote import (
    Identity,
    LocalKeyProvider,
    StaticTokenIdentityProvider,
    _admin_logins,
    _admin_size,
    _admin_store,
    server,
)
from opentine.remote import _state_file as state_file
from opentine.remote._admin_logins import MAX_PASSKEYS, Conflict


def _app(tmp_path, **admin):
    tokens = {"root": Identity("ann", "acme", ("admin",)),
              "other": Identity("bo", "other", ("reader",))}  # fmt: skip
    return server.reference_app(tmp_path / "remote", keys=LocalKeyProvider(b"k" * 32),
                                identities=StaticTokenIdentityProvider(tokens),
                                admin=admin)  # fmt: skip


def _call(app, method, path, body=None, token="root"):
    data = json.dumps(body).encode() if body is not None else b""
    environ = {"CONTENT_LENGTH": str(len(data)), "CONTENT_TYPE": "application/json",
               "PATH_INFO": path, "REQUEST_METHOD": method, "REMOTE_ADDR": "10.0.0.1",
               "HTTP_AUTHORIZATION": f"Bearer {token}", "wsgi.input": io.BytesIO(data)}  # fmt: skip
    seen: list = []
    out = b"".join(app(environ, lambda status, _headers: seen.append(status)))
    return int(seen[0].split()[0]), json.loads(out)


@pytest.fixture
def app(tmp_path):
    app = _app(tmp_path)
    assert _call(app, "POST", "/v1/tenants", {"name": "acme"})[0] == 201
    return app


RETENTION = "/v1/tenants/acme/retention"


@pytest.mark.parametrize("table", ["refs", "status", "tier"])
def test_a_retention_rule_name_is_at_most_200_characters(app, table):
    assert _call(app, "PUT", RETENTION, {table: {"n" * 200: 1}})[0] == 200
    for name in ("n" * 201, "a\nb"):
        status, body = _call(app, "PUT", RETENTION, {table: {name: 1}})
        assert status == 400 and "retention rule name" in body["error"]
    stored = _call(app, "GET", RETENTION)[1]["policy"][table]
    assert stored == {"n" * 200: 1.0}


def test_the_largest_policy_still_fits_and_a_larger_body_is_refused(app):
    table = {f"{n:03d}" + "x" * 197: 3650.0 for n in range(100)}
    policy = {"refs": table, "status": table, "tier": table}
    assert _call(app, "PUT", RETENTION, policy)[0] == 200
    status, body = _call(app, "PATCH", "/v1/tenants/acme", {"display_name": "x" * 70_000})
    assert status == 400 and "body is too large" in body["error"]


def test_the_state_is_parsed_once_per_change_not_once_per_request(app, monkeypatch):
    parsed: list[int] = []
    real = state_file.StateFile.fresh

    def counted(self):
        parsed.append(1)
        return real(self)

    monkeypatch.setattr(state_file.StateFile, "fresh", counted)
    for _ in range(20):
        assert _call(app, "GET", "/v1/tenants/acme/refs")[0] == 200
        assert _call(app, "GET", "/v1/tenants/other/refs", token="other")[0] == 200
    assert len(parsed) <= 1
    assert _call(app, "POST", "/v1/tenants/acme/archive", {})[0] == 200
    assert _call(app, "PUT", "/v1/tenants/acme/refs/heads%2Fx", {"new": "x"})[0] == 403


def test_a_state_file_another_process_replaced_is_read_again(app):
    store = app.service.admin.store
    assert store.tenant("acme")["display_name"] == "acme"
    state = json.loads(store.path.read_bytes())
    state["tenants"]["acme"]["display_name"] = "Changed elsewhere"
    store.path.write_text(json.dumps(state))
    assert store.tenant("acme")["display_name"] == "Changed elsewhere"


def test_a_change_that_fails_leaves_what_readers_see(app):
    store = app.service.admin.store
    with pytest.raises(RuntimeError), store.edit() as state:
        state["tenants"].clear()
        raise RuntimeError("stop")
    assert store.tenant("acme") is not None


def test_state_with_longer_rule_names_from_an_older_release_still_loads(tmp_path):
    root = tmp_path / "remote"
    (root / "admin").mkdir(parents=True)
    row = {"display_name": "Acme", "archived": False, "created": 1.0, "members": {"ann": "admin"},
           "settings": {}, "retention": {"keep_days": 1.0, "refs": {"r" * 5000: 2.0},
                                         "status": {}, "tier": {}}}  # fmt: skip
    (root / "admin" / "state.json").write_text(json.dumps({"tenants": {"acme": row}}))
    app = _app(tmp_path)
    assert _call(app, "GET", RETENTION)[1]["policy"] == row["retention"]
    assert _call(app, "PATCH", "/v1/tenants/acme", {"display_name": "New"})[0] == 200


def test_a_subject_holds_at_most_twenty_passkeys(app):
    store = app.service.admin.store
    for n in range(MAX_PASSKEYS):
        store.add_credential(f"key-{n}", {"subject": "ann"})
    with pytest.raises(Conflict) as refused:
        store.add_credential("one-more", {"subject": "ann"})
    assert refused.value.code == "passkey.limit"
    store.add_credential("another-subjects", {"subject": "bo"})
    assert store.credential("key-0") and store.credential("one-more") is None


def test_passkeys_past_the_limit_from_an_older_release_still_sign_in(app):
    store = app.service.admin.store
    with store.edit() as state:
        for n in range(MAX_PASSKEYS + 5):
            state["credentials"][f"old-{n}"] = {"subject": "ann", "sign_count": 1}
    store.bump_counter("old-24", 2)
    assert store.credential("old-24")["sign_count"] == 2


def test_one_more_session_than_the_limit_ends_the_oldest_of_that_subject(app, monkeypatch):
    monkeypatch.setattr(_admin_logins, "MAX_SESSIONS", 3)
    store = app.service.admin.store
    ticks = iter(range(1000, 2000))
    store.clock = lambda: next(ticks)
    first = store.open_session("bo", "dev")["token"]
    tokens = [store.open_session("ann", "dev")["token"] for _ in range(5)]
    assert [bool(store.session(token)) for token in tokens] == [False, False, True, True, True]
    assert store.session(first)


def test_only_tenants_a_subject_created_count_towards_its_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(_admin_store, "MAX_TENANTS_PER_SUBJECT", 2)
    store = _admin_store.AdminStore(tmp_path)
    for name in ("m1", "m2"):
        store.create_tenant(name, name, "mallory")
        store.set_member(name, "ann", "admin")
        store.set_member(name, "mallory", None)  # leaving does not free a place either
    assert "created_by" not in store.create_tenant("a1", "a1", "ann")
    store.create_tenant("a2", "a2", "ann")
    for subject in ("ann", "mallory"):
        with pytest.raises(Conflict, match="too many tenants"):
            store.create_tenant("more", "more", subject)


def test_tenants_of_an_older_server_count_for_their_only_admin(tmp_path, monkeypatch):
    monkeypatch.setattr(_admin_store, "MAX_TENANTS_PER_SUBJECT", 2)
    store = _admin_store.AdminStore(tmp_path)
    for name in ("t1", "t2"):
        store.create_tenant(name, name, "mallory")
        store.set_member(name, "ann", "reader")
    with store.edit() as state:
        for row in state["tenants"].values():
            del row["created_by"]
    store = _admin_store.AdminStore(tmp_path)
    store.create_tenant("a1", "a1", "ann")
    with pytest.raises(Conflict, match="too many tenants"):
        store.create_tenant("t3", "t3", "mallory")


def _size(store) -> int:
    return len(store.path.read_bytes())


def test_the_tenants_a_subject_created_share_one_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(_admin_size, "MAX_BYTES", 5000)
    store = _admin_store.AdminStore(tmp_path)
    policy = {"refs": {"\x7f" * 100 + str(n): 1.0 for n in range(5)}}
    for name in ("m1", "m2", "m3"):
        store.create_tenant(name, name, "mallory")
        store.set_member(name, "ann", "admin")
        store.set_member(name, "mallory", None)
    store.update_tenant("m1", retention=policy)
    for change in (
        lambda: [store.update_tenant(name, retention=policy) for name in ("m2", "m3")],
        lambda: [store.invite("m3", "reader", "mallory", 60) for _ in range(40)],
        lambda: [store.set_member("m2", f"{n}" * 100, "reader") for n in range(40)],
        lambda: [store.create_tenant(f"n{n}", "x" * 200, "mallory") for n in range(40)],
    ):
        with pytest.raises(Conflict) as refused:
            change()
        assert refused.value.code == "state.limit" and _size(store) < 6000
    store.create_tenant("b1", "b1", "bo")  # another creator has room of its own
    store.update_tenant("b1", retention=policy)
    store.update_tenant("m1", retention=None)
    store.update_tenant("m1", display_name="room again")


def test_a_full_state_answers_429_and_keeps_what_it_had(app, monkeypatch):
    monkeypatch.setattr(_admin_size, "MAX_BYTES", 600)
    status, body = _call(app, "PUT", RETENTION, {"refs": {"n" * 200 + "": 1, "m" * 200: 1,
                                                          "o" * 200: 1}})  # fmt: skip
    assert status == 429 and body["code"] == "state.limit"
    assert _call(app, "GET", RETENTION)[1]["policy"] is None


def test_state_past_the_size_limit_loads_and_can_shrink(tmp_path, monkeypatch):
    store = _admin_store.AdminStore(tmp_path)
    store.create_tenant("t1", "t1", "ann")
    store.update_tenant("t1", retention={"refs": {f"r{n}": 1.0 for n in range(200)}})
    with store.edit() as state:
        del state["tenants"]["t1"]["created_by"]  # as an older server wrote it
    monkeypatch.setattr(_admin_size, "MAX_BYTES", 1000)
    store = _admin_store.AdminStore(tmp_path)
    with pytest.raises(Conflict):
        store.set_member("t1", "bo", "reader")
    store.update_tenant("t1", archived=False)
    store.update_tenant("t1", retention={"refs": {f"r{n}": 1.0 for n in range(100)}})
    store.update_tenant("t1", retention=None)
    store.set_member("t1", "bo", "reader")


def test_past_the_limit_roles_change_and_an_archived_tenant_opens_and_shrinks(app, monkeypatch):
    members = "/v1/tenants/acme/members/"
    assert _call(app, "PUT", members + "bob", {"role": "admin"})[0] == 200
    assert _call(app, "PUT", members + "eve", {"role": "writer"})[0] == 200
    status, invited = _call(app, "POST", "/v1/tenants/acme/invitations", {"role": "writer"})
    assert status == 201
    monkeypatch.setattr(_admin_size, "MAX_BYTES", 10)  # as a large state from an older server
    assert _call(app, "PUT", members + "bob", {"role": "reader"})[0] == 200
    store = app.service.admin.store
    store.accept(invited["token"], "bob")
    assert store.role("acme", "bob") == "writer"
    for _ in range(3):
        assert _call(app, "POST", "/v1/tenants/acme/archive", {})[0] == 200
        assert _call(app, "POST", "/v1/tenants/acme/unarchive", {})[0] == 200
    assert _call(app, "POST", "/v1/tenants/acme/archive", {})[0] == 200
    assert _call(app, "DELETE", members + "bob")[0] == 200
    assert store.role("acme", "bob") is None
    status, body = _call(app, "DELETE", members + "ann")
    assert status == 409 and body["code"] == "member.last_admin"
    for method, path, sent in (
        ("PUT", members + "bob", {"role": "reader"}),
        ("PATCH", "/v1/tenants/acme", {"display_name": "x"}),
    ):  # an archived tenant takes no other change
        assert _call(app, method, path, sent)[1]["code"] == "tenant.archived"
    assert _call(app, "POST", "/v1/tenants/acme/unarchive", {})[0] == 200
    status, body = _call(app, "PUT", members + "new", {"role": "reader"})
    assert status == 429 and body["code"] == "state.limit"  # a new member still needs room
