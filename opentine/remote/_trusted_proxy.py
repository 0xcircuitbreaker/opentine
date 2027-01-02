"""``tine serve --trusted-proxy``: who the client is when a reverse proxy connects for it.

Login backoff counts failures per client address. Behind a proxy every request comes from
the proxy's address, so one client's failures would lock out all of them. For a connection
from a trusted proxy the client is the last ``X-Forwarded-For`` address that is not itself
a trusted proxy: each proxy appends the address it saw, so what a client writes into the
header stays to the left of that. From anyone else the header is ignored.
"""

from __future__ import annotations

import argparse
import ipaddress
from collections.abc import Callable, Iterable, Sequence
from typing import Any

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def add_proxy_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--trusted-proxy", action="append", default=[], metavar="IP_OR_CIDR",
        help="Take client addresses from this reverse proxy's X-Forwarded-For (repeatable)",
    )  # fmt: skip


def networks(values: Sequence[str]) -> list[Network]:
    try:
        return [ipaddress.ip_network(value) for value in values]
    except ValueError as exc:
        raise SystemExit(f"--trusted-proxy: {exc}") from None


def _is_port(text: str) -> bool:
    return 0 < len(text) <= 5 and text.isascii() and text.isdigit()


def _bare(text: str) -> str:
    """*text* without the brackets and the port some proxies write; else as it is."""
    if text.startswith("["):
        inside, closed, rest = text[1:].partition("]")
        port = not rest or (rest[0] == ":" and _is_port(rest[1:]))
        return inside if closed and ":" in inside and port else text
    host, _, port_text = text.partition(":")  # an IPv6 address has more than one colon
    return host if _is_port(port_text) else text


def _address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address in *text*: as it is, in brackets, or with the port some proxies add."""
    try:
        found = ipaddress.ip_address(_bare(text.strip()))
    except ValueError:
        return None
    return getattr(found, "ipv4_mapped", None) or found


def client(peer: str, forwarded: str, trusted: Sequence[Network]) -> str:
    """The client of a request *peer* sent with the ``X-Forwarded-For`` value *forwarded*."""
    for entry in reversed(forwarded.split(",")):
        address = _address(peer)
        if address is None or not any(address in network for network in trusted):
            break
        found = _address(entry)
        if found is None:
            break
        peer = str(found)
    return peer


def behind(app: Callable[..., Iterable[bytes]], trusted: Sequence[Network]) -> Any:
    """*app*, seeing the client's address as ``REMOTE_ADDR``."""
    if not trusted:
        return app

    def forwarded(environ: dict[str, Any], start_response: Any) -> Iterable[bytes]:
        header = environ.get("HTTP_X_FORWARDED_FOR")
        if header:
            peer = client(environ.get("REMOTE_ADDR") or "", header, trusted)
            environ = {**environ, "REMOTE_ADDR": peer}
        return app(environ, start_response)

    return forwarded


__all__ = ["add_proxy_argument", "behind", "client", "networks"]
