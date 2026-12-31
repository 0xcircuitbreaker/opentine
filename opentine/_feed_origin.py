"""How ``tine feed`` reaches a server: one origin per bearer token, no redirects.

A feed list names servers of different owners, so a token belongs to one origin
(scheme, host and port): ``--source-token URL=ENV``, or ``--token-env ENV`` when every
URL in the list has the same origin. It is sent over ``https://`` or to a loopback
IP address, and a redirect is an error, so it never travels on to another host.
"""

from __future__ import annotations

import os
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from opentine._feed import FeedError

_PORTS = {"http": 80, "https": 443}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # the 3xx answer is then an HTTPError


def is_url(source: str) -> bool:
    return source.startswith(("http://", "https://"))


def origin(url: str) -> tuple[str, str, int]:
    try:
        parts = urlsplit(url)
        port = parts.port or _PORTS[parts.scheme]
    except (KeyError, ValueError) as exc:
        raise FeedError("feed.unreachable", f"{url}: not an http(s) URL") from exc
    return parts.scheme, (parts.hostname or "").rstrip("."), port


def tokens(sources: list[str], token_env: str | None, scoped: list[str]) -> dict[tuple, str]:
    """``{origin: token}`` for *sources*; ``FeedError`` when a token has no single owner."""
    found: dict[tuple, str] = {}
    origins = {origin(source) for source in sources if is_url(source)}
    for item in scoped:
        url, eq, env = item.rpartition("=")
        if not eq or not env or not is_url(url) or origin(url) not in origins:
            raise FeedError("feed.token-origin", "--source-token is URL=ENV, for a listed source")
        found[origin(url)] = os.environ.get(env, "")
    if token_env:
        if len(origins) > 1:
            raise FeedError("feed.token-origin", "--token-env would send one token to "
                            f"{len(origins)} servers; name its server: --source-token "
                            "URL=ENV")  # fmt: skip
        for where in origins:
            found.setdefault(where, os.environ.get(token_env, ""))
    return found


def authorize(request: urllib.request.Request, token: str) -> None:
    """Add *token* to *request*, over HTTPS or loopback only."""
    if not token:
        return
    from opentine.repository._http import require_secure_remote

    try:
        require_secure_remote(request.full_url, allow_insecure=False)
    except ValueError as exc:
        raise FeedError("feed.token-insecure", f"a token needs https://: {exc}") from exc
    request.add_header("Authorization", f"Bearer {token}")


def open_direct(request: urllib.request.Request, timeout: float) -> Any:
    """``urlopen`` that follows no redirect, and hands no plain ``http://`` token to a proxy.

    A token goes over ``http://`` to this machine only, so such a request leaves out the
    proxy the environment names; over ``https://`` a proxy sees the host and no more.
    """
    handlers: list[Any] = [_NoRedirect()]
    if request.has_header("Authorization") and origin(request.full_url)[0] == "http":
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers).open(request, timeout=timeout)


__all__ = ["authorize", "is_url", "open_direct", "origin", "tokens"]
