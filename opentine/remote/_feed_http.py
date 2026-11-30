"""``GET|PUT /v1/tenants/T/feed``: a verified-results feed on ``tine serve`` (0.99).

``PUT feed`` (the ``update_ref`` permission) stores a feed snapshot (``tine
feed show --json``) for the tenant. The server checks it as a subscriber
would (:mod:`opentine._feed_check`): the log key is the one the tenant's first
upload used, the snapshot is self-consistent and extends the stored one (a
rollback, fork or truncation is ``409`` with its ``feed.*`` code), and every
entry's object hashes to its id and carries a verifying signature bound to its
signer. The server signs nothing and trusts no verdict: whether a verdict
counts is each subscriber's decision. The accepted size is written to the
audit log (``update_ref`` row named ``feed/<origin>``), so it is also in the
server's transparency log.

``GET feed`` (``read_ref``) answers the stored snapshot bytes. A feed is
private by default: only callers who may read the tenant see it, and a hub
lists it only when its publisher opted in (``listed``).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from opentine import _feed_check, _feed_trust
from opentine._feed import FeedError
from opentine.remote.backend import valid_tenant
from opentine.repository import _tlog
from opentine.repository._paths import atomic_bytes, durable_directory

PREFIX = "feed"


def folder(root: Path, tenant: str) -> Path:
    return Path(root) / ".feed" / valid_tenant(tenant)


def _check(base: Path, raw: bytes) -> dict[str, Any]:
    data = _feed_check.parse(raw)
    try:
        seen = json.loads((base / "state.json").read_bytes())
    except FileNotFoundError:
        seen = None
    if seen is not None and (data["origin"] != seen["origin"] or data["vkey"] != seen["vkey"]):
        raise FeedError("feed.key-changed", "this tenant's feed has another origin or log key")
    opened = _feed_check.open_snapshot(data, data["vkey"])
    _feed_check.extends(seen, opened)
    for oid in opened["entries"]:
        payload = _feed_check.entry_payload(opened, oid)
        status, code, detail = _feed_trust.check_verdict(payload, set(), "no trust is decided")
        if status == "rejected":  # forged or unbound; trust is each subscriber's decision
            raise FeedError(code, f"{oid}: {detail}")
    return opened


def _put(app: Any, identity, tenant: str, base: Path, environ, sr):
    import base64

    raw = app._body(environ)
    durable_directory(base)
    with _tlog.log_lock(base):
        try:
            opened = _check(base, raw)
        except FeedError as exc:
            status = "400 Bad Request" if exc.code == "feed.malformed" else "409 Conflict"
            return app._json_response(sr, status, {"error": str(exc), "code": exc.code})
        atomic_bytes(base / "snapshot.json", raw)
        state = {"origin": opened["origin"], "vkey": json.loads(raw)["vkey"],
                 "size": opened["size"],
                 "root": base64.b64encode(opened["root"]).decode("ascii")}  # fmt: skip
        atomic_bytes(base / "state.json", json.dumps(state, sort_keys=True).encode("utf-8"))
    digest = hashlib.sha256(raw).hexdigest()
    details = {"name": f"{PREFIX}/{opened['origin']}", "new": digest}
    app.service._audit(identity, tenant, "update_ref", "ok", details)
    return app._json_response(sr, "200 OK", {"stored": True, "origin": opened["origin"],
                                             "size": opened["size"], "sha256": digest})  # fmt: skip


def route(app: Any, identity, tenant: str, resource: str, method: str, environ, sr):
    """The ``feed`` route, or ``None`` when *resource* is not it."""
    if resource != PREFIX:
        return None
    root = getattr(app.service.objects, "root", None)
    if root is None or method not in ("GET", "PUT"):
        return app._json_response(sr, "404 Not Found", {"error": "not found"})
    base = folder(root, tenant)
    if method == "PUT":
        app.service._authorize(identity, "update_ref", tenant)
        return _put(app, identity, tenant, base, environ, sr)
    app.service._authorize(identity, "read_ref", tenant)
    try:
        body = (base / "snapshot.json").read_bytes()
    except FileNotFoundError:
        return app._json_response(sr, "404 Not Found", {"error": "not found"})
    sr("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])
    return [body]


__all__ = ["PREFIX", "folder", "route"]
