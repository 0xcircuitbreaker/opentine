"""What a refused remote request tells the user: the status, the path and what to check."""

from __future__ import annotations

import json
import re
from urllib.parse import urlparse

import httpx

from opentine.repository._refs import normalize_ref

MAX_ERROR_BYTES = 4096
_REFS = re.compile(r"/v1/tenants/([^/]+)/refs")
_REFUSED = re.compile(r"forbidden: the trust policy does not admit (\S+)")


def raise_for_status(response: httpx.Response) -> None:
    """Refuse an error response without echoing the URL's credentials or query.

    httpx's own message carries the full request URL, so a token in a query
    string or in userinfo travelled into tracebacks, CLI errors and CI logs.
    """
    if response.is_success:
        return
    path = urlparse(str(response.request.url)).path
    raise ValueError(f"remote returned HTTP {response.status_code} for {path}{_hint(response)}")


def _hint(response: httpx.Response) -> str:
    status, path = response.status_code, urlparse(str(response.request.url)).path
    if status == 401:
        return ": the server did not accept the token; check --token-file or TINE_REMOTE_TOKEN"
    if status == 404 and (found := _REFS.fullmatch(path)):
        # The server gives one 404 for both, so it never says which tenants exist.
        return f": tenant {found[1]} was not found, or this token may not read it"
    if status == 403 and (ref := _refused_ref(response)):
        return f": the server's trust policy does not admit {ref}"
    return ""


def _refused_ref(response: httpx.Response) -> str | None:
    """The ref a trust policy refused; nothing else of the server's text is shown."""
    data = bytearray()
    try:
        chunks = (response.content,) if response.is_stream_consumed else response.iter_raw()
        for chunk in chunks:
            data.extend(chunk)
            if len(data) > MAX_ERROR_BYTES:
                return None
        value = json.loads(bytes(data))
        found = _REFUSED.fullmatch(str(value.get("error")))
        return normalize_ref(found[1]) if found else None
    except (httpx.HTTPError, AttributeError, RecursionError, ValueError):
        return None


__all__ = ["raise_for_status"]
