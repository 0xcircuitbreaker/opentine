"""``tine feed push URL``: upload this repository's feed snapshot to ``tine serve`` (0.99).

``PUT <URL>/feed`` with the snapshot's canonical JSON and, when ``--token-env``
names a set variable, its bearer token. The server checks the upload as a
subscriber would (:mod:`opentine.remote._feed_http`) and answers ``409`` with a
``feed.*`` code for a rollback, fork or forged entry.
"""

from __future__ import annotations

import os
from typing import Any

from opentine import _json_shallow
from opentine._feed import FeedError

MAX_REPLY = 1 << 16


def push(url: str, snapshot: bytes, token_env: str | None, opener: Any = None) -> dict[str, Any]:
    import urllib.error
    import urllib.request

    if not url.startswith(("http://", "https://")):
        raise FeedError("feed.unreachable", "push needs an http(s) tine serve tenant URL")
    request = urllib.request.Request(url.rstrip("/") + "/feed", data=snapshot, method="PUT")
    request.add_header("Content-Type", "application/json")
    token = os.environ.get(token_env, "") if token_env else ""
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with (opener or urllib.request.urlopen)(request, timeout=30) as response:
            reply = _json_shallow.loads(response.read(MAX_REPLY))
    except urllib.error.HTTPError as exc:
        try:
            detail = _json_shallow.loads(exc.read(MAX_REPLY))
        except ValueError:
            detail = {}
        code = detail.get("code") if isinstance(detail, dict) else None
        message = detail.get("error") if isinstance(detail, dict) else None
        raise FeedError(str(code or "feed.refused"), str(message or exc)) from exc
    except (OSError, ValueError) as exc:
        raise FeedError("feed.unreachable", f"{url}: {exc}") from exc
    if not isinstance(reply, dict):
        raise FeedError("feed.refused", "the server's reply is not a JSON object")
    return {"command": "feed push", "schema": "tine-cli-feed-ops/1", "ok": True,
            "stored": reply.get("stored") is True, "origin": str(reply.get("origin")),
            "size": int(reply.get("size") or 0)}  # fmt: skip


__all__ = ["push"]
