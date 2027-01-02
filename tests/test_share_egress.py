"""What a share link serves counts towards its tenant's egress limit."""

from __future__ import annotations

import io
import json

from opentine import Run
from opentine.graph import StepKind
from opentine.remote import Identity, LocalKeyProvider, StaticTokenIdentityProvider, server
from opentine.repository import Repo


def _app(tmp_path, limit):
    tokens = {"w": Identity("wes", "acme", ("writer",)), "b": Identity("bo", "other", ("writer",))}
    return server.reference_app(tmp_path / "remote", keys=LocalKeyProvider(b"k" * 32),
                                identities=StaticTokenIdentityProvider(tokens),
                                limits={"tenants": {"acme": {"egress_bytes": limit}}})  # fmt: skip


def _call(app, method, path, body=None, token=None, **extra):
    data = json.dumps(body).encode() if body is not None else b""
    environ = {"CONTENT_LENGTH": str(len(data)), "CONTENT_TYPE": "application/json",
               "PATH_INFO": path, "REQUEST_METHOD": method, "REMOTE_ADDR": "10.0.0.1",
               "wsgi.input": io.BytesIO(data), **extra}  # fmt: skip
    if token:
        environ["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    seen: dict = {}
    answer = app(environ, lambda status, headers: seen.update(status=status, headers=dict(headers)))
    out = b"".join(answer)
    getattr(answer, "close", lambda: None)()
    return int(seen["status"].split()[0]), seen["headers"], out


def _shared_run(app, tmp_path, tenant, token) -> tuple[str, str]:
    repo = Repo.init(tmp_path / f"local-{tenant}")
    run = Run(id="r1")
    run.add_step(StepKind.done, {"text": "hello"})
    oid = repo.put_run(run).run_id
    who = app.service.authenticate({"authorization": f"Bearer {token}"})
    app.service.install_pack(who, tenant, repo.pack())
    status, _, body = _call(app, "POST", f"/v1/tenants/{tenant}/shares", {"run": oid}, token)
    assert status == 201
    return oid, json.loads(body)["token"]


def test_share_downloads_are_metered_and_stop_at_the_limit(tmp_path):
    app = _app(tmp_path, limit=10**6)
    oid, link = _shared_run(app, tmp_path, "acme", "w")
    before = app.limits.used("acme", "egress_bytes")
    sent = 0
    for method, path, body in (("GET", "", None), ("GET", f"/objects/{oid}", None),
                               ("POST", "/closure", {})):  # fmt: skip
        status, _, out = _call(app, method, f"/v1/share/{link}{path}", body)
        assert status == 200
        sent += len(out)
    assert app.limits.used("acme", "egress_bytes") == before + sent

    app.limits.charge("acme", "egress_bytes", 10**6)
    status, headers, out = _call(app, "GET", f"/v1/share/{link}/objects/{oid}")
    assert status == 429 and json.loads(out) == {"error": "egress quota exceeded"}
    assert int(headers["Retry-After"]) > 0 and headers["Referrer-Policy"] == "no-referrer"
    assert _call(app, "GET", f"/v1/share/{link}x")[0] == 404
    assert _call(app, "GET", "/v1/share/tine_share_" + "A" * 43)[0] == 404


def test_one_tenants_used_up_egress_does_not_stop_anothers_shares(tmp_path):
    app = _app(tmp_path, limit=0)
    oid, link = _shared_run(app, tmp_path, "other", "b")
    assert _call(app, "GET", f"/v1/share/{link}/objects/{oid}")[0] == 200
    used = app.limits.used("other", "egress_bytes")
    etag = {"HTTP_IF_NONE_MATCH": f'"{oid}"'}
    assert _call(app, "GET", f"/v1/share/{link}/objects/{oid}", **etag)[0] == 304
    assert app.limits.used("other", "egress_bytes") == used
