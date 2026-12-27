"""What a configured remote may be called and point at (``tine remote``)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from opentine.repository._refs import normalize_ref

REMOTE_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


def check_remote_name(name: Any) -> str:
    """*name*, when the refs a fetch writes (``remotes/<name>/...``) are legal.

    The ref rules refuse more than the character set: Windows device names
    (``con``, ``nul.txt``), ``a.lock``, ``a..b`` and a trailing dot. Such a name
    was accepted here and every fetch from it then failed after the download.
    """
    if not isinstance(name, str) or not REMOTE_NAME.fullmatch(name):
        raise ValueError(f"invalid remote name {name!r}: use [a-z0-9][a-z0-9._-]*")
    try:
        normalize_ref(f"remotes/{name}/x")
    except ValueError:
        raise ValueError(
            f"invalid remote name {name!r}: it names the refs remotes/{name}/*, so it cannot be "
            "a Windows device name, contain '..', or end in '.' or '.lock'"
        ) from None
    return name


def check_url(url: Any) -> str:
    parts = urlsplit(url) if isinstance(url, str) else None
    if parts is None or parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"remote URL must be http(s)://host[/path], got {url!r}")
    if parts.username or parts.password or parts.query or parts.fragment:
        # The same refusal the transport makes: a credential in a URL leaks into
        # error text, logs and this file. Use --token-file instead.
        raise ValueError("remote URL must not carry credentials, a query or a fragment")
    return url


__all__ = ["REMOTE_NAME", "check_remote_name", "check_url"]
