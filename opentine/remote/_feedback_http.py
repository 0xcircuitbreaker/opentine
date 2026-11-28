"""``POST feedback``: end-user ratings of a run through a ``feedback`` token (0.94).

A ``feedback`` role token (:mod:`opentine.remote._token_roles`) may make this
call and nothing else (it reads nothing, uploads nothing and moves no ref)::

    POST /v1/tenants/T/feedback  {"run": "run:sha256:HEX", "rating": 1..5, "note": "..."}

The run must be held by the tenant; otherwise the answer is the uniform
``404``. A token whose agent id authored the run (compared as approve tokens
compare it: the run's author fields and the token store's authorship rows) answers ``403 {"code":
"feedback.self"}``. One token rates one run once: the row is stored under a name derived
from the token id and the run, published with a hard link that fails when the
name exists, so a replay or a duplicate answers ``409 {"code":
"feedback.duplicate"}`` and stores nothing. Any other identity answers ``403
{"code": "feedback.role"}``.

The server signs nothing. It stores the row in
``<objects root>/.feedback/<tenant>/`` (outside every object tree and ref
listing) and writes an ``update_ref`` audit row (name ``feedback/<run>``, new
= the row's digest), so it is in the transparency log. ``tine feedback
import`` (:mod:`opentine._feedback`) later checks each row's token against the
token store and signs it as end-user feedback with a pinned operator key.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from opentine import _json_shallow
from opentine.kernel import canonical_json
from opentine.remote import _token_roles as roles
from opentine.remote.backend import valid_tenant

PREFIX = "feedback"
ACTION = "feedback@scoped"
RUN_RE = re.compile(r"run:sha256:[0-9a-f]{64}")
RATINGS = range(1, 6)
MAX_NOTE = 500
MAX_ROWS = 100_000


def folder(root: Path, tenant: str) -> Path:
    return Path(root) / ".feedback" / valid_tenant(tenant)


def row_name(token: str, run: str) -> str:
    return hashlib.sha256(f"{token}\n{run}".encode()).hexdigest()[:32] + ".json"


def check_body(body: dict[str, Any]) -> tuple[str, int, str]:
    run, rating, note = body.get("run"), body.get("rating"), body.get("note", "")
    if not (isinstance(run, str) and RUN_RE.fullmatch(run)):
        raise ValueError("run is a run:sha256: oid")
    if type(rating) is not int or rating not in RATINGS:
        raise ValueError("rating is an integer from 1 to 5")
    if not isinstance(note, str) or len(note) > MAX_NOTE or not note.isprintable():
        raise ValueError(f"note is at most {MAX_NOTE} printable characters")
    return run, rating, note


def rows(root: Path, tenant: str) -> list[dict[str, Any]]:
    """The stored rows of *tenant*, by name (each ``{"name", "row", "sha256"}``)."""
    base = folder(root, tenant)
    out = []
    names = sorted(p for p in base.glob("*.json")) if base.is_dir() else []
    for path in names[:MAX_ROWS]:
        raw = path.read_bytes()
        out.append({"name": path.name, "row": _json_shallow.loads(raw.decode("utf-8")),
                    "sha256": hashlib.sha256(raw).hexdigest()})  # fmt: skip
    return out


def _held(app: Any, tenant: str, run: str) -> bool:
    try:
        app.service.objects.get(tenant, run)
    except (KeyError, FileNotFoundError, ValueError):
        return False
    return True


def _own_run(service: Any, identity: Any, tenant: str, run: str) -> bool:
    ids = roles._payload_ids(service, tenant, run) or set()
    lookup = getattr(service, "authors_of", None)
    if callable(lookup):
        ids |= lookup(tenant, run)
    return bool({roles.same_id(item) for item in ids} & roles.own_ids(identity))


def feedback_route(app: Any, identity, tenant: str, environ, sr):
    from opentine._utc import rfc3339_utc
    from opentine.remote._review_store import _create
    from opentine.remote._token_scope import SCOPE_CLAIM

    root = getattr(app.service.objects, "root", None)
    if root is None:
        return app._json_response(sr, "404 Not Found", {"error": "not found"})
    if roles.role(identity) != "feedback":
        body = {"error": "feedback is posted with a feedback token", "code": "feedback.role"}
        return app._json_response(sr, "403 Forbidden", body)
    try:
        app.service._authorize(identity, ACTION, tenant)
    except PermissionError:
        return app._json_response(sr, "404 Not Found", {"error": "not found"})
    try:
        run, rating, note = check_body(app._json(environ, "run", "rating", "note"))
    except ValueError as exc:
        return app._json_response(sr, "400 Bad Request", {"error": str(exc)})
    if not _held(app, tenant, run):
        return app._json_response(sr, "404 Not Found", {"error": "not found"})
    if _own_run(app.service, identity, tenant, run):
        body = {"error": "this token's agent id authored the run", "code": "feedback.self"}
        return app._json_response(sr, "403 Forbidden", body)
    scope = (identity.claims or {}).get(SCOPE_CLAIM) or {}
    token = str(scope.get("token") or "")
    if not token:
        return app._json_response(sr, "403 Forbidden", {"error": "no token id",
                                                        "code": "feedback.role"})  # fmt: skip
    row = {"run": run, "rating": rating, "note": note, "token": token,
           "agent": roles.agent(identity), "tenant": tenant,
           "received_at": rfc3339_utc()}  # fmt: skip
    digest = hashlib.sha256(canonical_json(row)).hexdigest()
    if not _create(folder(root, tenant) / row_name(token, run), row):
        app.service._audit(identity, tenant, "update_ref", "refused", {"feedback": "duplicate"})
        body = {"error": "this token already rated this run", "code": "feedback.duplicate"}
        return app._json_response(sr, "409 Conflict", body)
    details = {"name": f"{PREFIX}/{run}", "new": digest}
    app.service._audit(identity, tenant, "update_ref", "ok", details)
    return app._json_response(sr, "201 Created", {"stored": True, "sha256": digest})


def route(app: Any, identity, tenant: str, resource: str, method: str, environ, sr):
    """The ``feedback`` route, or ``None`` when *resource* is not it."""
    if resource != PREFIX:
        return None
    if method != "POST":
        return app._json_response(sr, "404 Not Found", {"error": "not found"})
    return feedback_route(app, identity, tenant, environ, sr)


__all__ = ["ACTION", "PREFIX", "RATINGS", "check_body", "feedback_route", "folder", "route",
           "row_name", "rows"]  # fmt: skip
