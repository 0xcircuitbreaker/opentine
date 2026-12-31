"""0.52 quotas: published fair-use limits; 507 for storage, 429 for egress; nothing deleted."""

from __future__ import annotations

import json

import pytest

from opentine import _jsonschema
from opentine.remote._gateway import stores
from opentine.remote._limits import FAIR_USE, UNLIMITED, LimitExceeded, Limits
from opentine.remote._openapi import build
from tests._auth_helpers import call, local_run, make_app, push

PACK = "application/vnd.opentine.pack"


def _valid(name: str, value) -> list[str]:
    schema = {"$ref": f"#/components/schemas/{name}", "components": build()["components"]}
    return _jsonschema.validate(schema, value)


def test_limits_and_auth_methods_are_public_unsigned_documents(tmp_path):
    app = make_app(tmp_path / "remote")
    status, _, body = call(app, "GET", "/v1/limits", token=None)
    limits = json.loads(body)
    assert status == 200 and limits["never_deletes"] is True
    # A self-hosted server is unlimited unless the operator opts in; fair use is published.
    assert limits["defaults"] == UNLIMITED and limits["fair_use"] == FAIR_USE
    opted = make_app(tmp_path / "opted", limits={"base": "fair-use"})
    assert json.loads(call(opted, "GET", "/v1/limits", token=None)[2])["defaults"] == FAIR_USE
    assert limits["status"] == {"storage_bytes": 507, "egress_bytes": 429, "mirror_bytes": 507,
                                "runner_minutes": 429}  # fmt: skip
    assert _valid("Limits", limits) == []
    methods = json.loads(call(app, "GET", "/v1/auth-methods", token=None)[2])
    assert _valid("AuthMethods", methods) == []


def test_a_full_tenant_gets_507_and_keeps_everything(tmp_path):
    app = make_app(tmp_path / "remote", limits={"tenants": {"acme": {"storage_bytes": 4096}}})
    kept = push(app, tmp_path, "kept", "heads/main")  # in-process: not metered
    run_id, pack = local_run(tmp_path, "small", 500)
    first = call(app, "POST", "/v1/tenants/acme/packs", raw=pack, content_type=PACK)
    assert first[0] == 201
    used = app.limits.used("acme", "storage_bytes")
    assert used == len(pack)
    big_id, big = local_run(tmp_path, "huge", 8000)
    status, headers, body = call(app, "POST", "/v1/tenants/acme/packs", raw=big,
                                 content_type=PACK)  # fmt: skip
    assert (status, json.loads(body)) == (507, {"error": "storage quota exceeded"})
    assert not app.service.objects.has("acme", big_id)
    assert app.service.objects.has("acme", kept) and app.service.objects.has("acme", run_id)
    assert app.service.index.list_refs("acme") == {"heads/main": kept}
    assert app.limits.used("acme", "storage_bytes") == used  # a refusal is not charged
    usage = json.loads(call(app, "GET", "/v1/tenants/acme/usage")[2])
    assert usage["usage"]["storage_bytes"] == {"limit": 4096, "used": used, "window": "total"}
    assert _valid("Usage", usage) == []
    # Another tenant's caller learns nothing about acme's quota: the usual refusal.
    other = call(app, "POST", "/v1/tenants/acme/packs", raw=big, content_type=PACK,
                 token="other-token")  # fmt: skip
    assert other[0] == 404  # 0.52 uniform 404: not its tenant


def test_egress_over_the_daily_limit_is_429_with_retry_after(tmp_path):
    clock = [1_700_000_000.0]
    app = make_app(tmp_path / "remote", limits={"defaults": {"egress_bytes": 2000}})
    app.limits.now = lambda: clock[0]
    push(app, tmp_path, "one", "heads/main")
    seen = []
    for _ in range(50):
        status, headers, _ = call(app, "GET", "/v1/tenants/acme/refs")
        seen.append(status)
        if status == 429:
            break
    assert seen[0] == 200 and seen[-1] == 429
    assert 0 < int(headers["Retry-After"]) <= 86400
    assert call(app, "GET", "/v1/tenants/acme/refs", token=None)[0] == 401  # never an oracle
    assert call(app, "GET", "/v1/limits", token=None)[0] == 200  # public docs are not metered
    clock[0] += 86400
    assert call(app, "GET", "/v1/tenants/acme/refs")[0] == 200  # a new UTC day


def test_null_is_unlimited_and_bad_limit_files_are_refused(tmp_path):
    limits = Limits(tmp_path, {"base": "fair-use", "defaults": {"storage_bytes": None}})
    limits.charge("acme", "storage_bytes", 10**15)
    limits.check("acme", "storage_bytes", 10**15)
    limits.check("acme", "runner_minutes", 5)
    limits.charge("acme", "runner_minutes", FAIR_USE["runner_minutes"])
    try:
        limits.check("acme", "runner_minutes", 1)
    except LimitExceeded as exc:
        assert exc.status == 429 and exc.retry_after
    else:  # pragma: no cover
        raise AssertionError("runner minutes over the limit must refuse")
    for bad in ({"defaults": {"disk": 1}}, {"defaults": {"storage_bytes": -1}},
                {"defaults": {"storage_bytes": True}}, {"other": {}}, {"tenants": []},
                {"base": "hosted"}):  # fmt: skip
        try:
            Limits(tmp_path / "x", bad)
        except ValueError:
            continue
        raise AssertionError(bad)  # pragma: no cover


def test_every_route_that_keeps_its_body_counts_against_storage(tmp_path):
    app = make_app(tmp_path / "remote", limits={"tenants": {"acme": {"storage_bytes": 3000}}})
    tasks = [{"task": f"t{n}", "title": "t" * 1000} for n in range(4)]
    statuses = [call(app, "POST", "/v1/tenants/acme/coord/tasks", task)[0] for task in tasks]
    assert statuses[:2] == [201, 201] and statuses[-1] == 507
    size = len(json.dumps(tasks[0]))
    assert app.limits.used("acme", "storage_bytes") == statuses.count(201) * size
    assert call(app, "GET", "/v1/tenants/acme/refs")[0] == 200  # reading goes on


def test_requests_running_at_once_cannot_share_the_last_of_a_quota(tmp_path, monkeypatch):
    from opentine.coord import _tasks

    app = make_app(tmp_path / "remote", limits={"tenants": {"acme": {"storage_bytes": 1500}}})
    path, inner, add = "/v1/tenants/acme/coord/tasks", [], _tasks.add

    def slow(repo, task, title="", **kwargs):
        if task == "t0":  # while t0 is being stored
            inner.append(call(app, "POST", path, {"task": "t1", "title": "t" * 1000})[0])
        return add(repo, task, title, **kwargs)

    monkeypatch.setattr(_tasks, "add", slow)
    body = {"task": "t0", "title": "t" * 1000}
    assert call(app, "POST", path, body)[0] == 201 and inner == [507]
    assert app.limits.used("acme", "storage_bytes") == len(json.dumps(body))
    assert call(app, "POST", path, {"task": "t0", "title": ""})[0] == 409  # exists: given back
    assert app.limits.used("acme", "storage_bytes") == len(json.dumps(body))
    # An outsider's request reserves nothing, and is told nothing.
    assert call(app, "POST", path, body, token="other-token")[0] in (403, 404)
    assert app.limits.used("acme", "storage_bytes") == len(json.dumps(body))


def test_a_sessions_requests_count_against_the_tenants_quota(tmp_path):
    app = make_app(tmp_path / "remote", limits={"tenants": {"acme": {"storage_bytes": 1500}}},
                   admin={"dev_login": True})  # fmt: skip
    app.service.admin.store.create_tenant("acme", "Acme", "dev:ann")
    login = call(app, "POST", "/v1/auth/dev/login", {"subject": "ann"}, token=None)
    session = json.loads(login[2])["token"]
    codes = [call(app, "POST", "/v1/tenants/acme/coord/tasks", {"task": f"t{n}",
                  "title": "t" * 1000}, token=session)[0] for n in range(2)]  # fmt: skip
    assert codes == [201, 507]


def test_ref_moves_and_webhooks_count_and_a_tombstone_counts_once(tmp_path):
    from opentine._tombstone import build, sign

    limits = {"tenants": {"acme": {"storage_bytes": 100_000}}}
    app = make_app(tmp_path / "remote", limits=limits)
    run = push(app, tmp_path, "kept", "heads/main")
    blob = "blob:sha256:" + "7" * 64
    stone = sign(build(blob, "gone", "alice"), b"k" * 32, algorithm="hmac-sha256")
    hook = {"url": "https://hooks.example.com/" + "a" * 500, "kinds": ["run.created"]}
    sent = [("PUT", f"tombstones/{blob}", stone, 1), ("PUT", f"tombstones/{blob}", stone, 0),
            ("PUT", "refs/heads/two", {"new": run, "expected_old": None}, 1),
            ("POST", "webhooks", hook, 1)]  # fmt: skip
    for method, path, body, times in sent:
        before = app.limits.used("acme", "storage_bytes")
        status = call(app, method, f"/v1/tenants/acme/{path}", body)[0]
        assert status in (200, 201), path
        cost = app.limits.used("acme", "storage_bytes") - before
        assert cost == times * len(json.dumps(body)), path


@pytest.mark.parametrize("resource,method,kept", [
    ("packs/ab", "PATCH", True), ("packs", "POST", False), ("coord/tasks", "POST", True),
    ("reviews/x/items", "POST", True), ("project", "PUT", True), ("feed", "PUT", True),
    ("feedback", "POST", True), ("tombstones/x", "PUT", True), ("import", "POST", True),
    ("negotiate", "POST", False), ("search", "POST", False), ("feed", "GET", False),
])  # fmt: skip
def test_which_requests_are_stored(resource, method, kept):
    assert stores(resource, method) is kept
