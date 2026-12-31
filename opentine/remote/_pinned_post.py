"""One POST to a checked address, with a total time limit (0.45.1).

The name is looked up once, every address it has is checked, and the connection goes to
the address that was checked. :data:`DEADLINE` covers all of it: the lookup, connecting,
sending, and an answer that arrives a byte at a time.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from opentine.remote import _webhooks

TIMEOUT = 10.0  # of one connect, read or write
DEADLINE = 20.0  # of the whole attempt
_LATE = "the receiver took too long to answer"


class _Held:
    """The socket of one connection, for as long as the attempt lasts.

    ``http.client`` lets go of its ``sock`` once it has the headers of an answer that ends
    with the connection, and goes on reading from it; so the deadline keeps its own.
    """

    def __init__(self) -> None:
        self.sock: Any = None
        self.ended = False

    def keep(self, sock: Any) -> Any:
        self.sock = sock
        if self.ended:  # the deadline passed while there was no socket to end
            sock.close()
            raise TimeoutError(_LATE)
        return sock

    def end(self) -> None:
        self.ended, sock = True, self.sock
        try:
            if sock is not None:
                socket.socket.shutdown(sock, socket.SHUT_RDWR)
        except OSError:
            pass


class _Plain(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, address: str, held: _Held, **kwargs: Any):
        super().__init__(host, port, **kwargs)
        self._address, self._held = address, held

    def connect(self) -> None:
        self.sock = self._held.keep(
            socket.create_connection((self._address, self.port), self.timeout)
        )


class _Pinned(_Plain):
    """HTTPS to *address*, with SNI and certificate checks for *host*."""

    default_port = 443

    def connect(self) -> None:
        super().connect()
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        wrapped = context.wrap_socket(
            self.sock, server_hostname=self.host, do_handshake_on_connect=False
        )
        self.sock = self._held.keep(wrapped)
        self.sock.do_handshake()  # with the socket held, so the deadline can end it


class _Deadline:
    """End *held*'s socket after *seconds*: each read has its own timeout, and a peer that
    sends a byte at a time never reaches it."""

    def __init__(self, held: _Held, seconds: float):
        self.held = held
        self._timer = threading.Timer(max(0.0, seconds), held.end)
        self._timer.daemon = True

    def __enter__(self) -> _Deadline:
        self._timer.start()
        return self

    def __exit__(self, kind: Any, exc: BaseException | None, trace: Any) -> None:
        self._timer.cancel()
        expected = (OSError, ValueError, http.client.HTTPException)
        if self.held.ended and (exc is None or isinstance(exc, expected)):
            raise TimeoutError(_LATE) from exc


def pinned_post(url: str, address: str, body: bytes, headers: dict[str, str],
                timeout: float = TIMEOUT,
                deadline: float = DEADLINE) -> tuple[int, bytes]:  # fmt: skip
    """POST to the already-checked *address*; certificate and SNI still name the host."""
    parts = urlsplit(url)
    secure, held = parts.scheme == "https", _Held()
    conn = (_Pinned if secure else _Plain)(
        parts.hostname or "", parts.port or (443 if secure else 80), address, held,
        timeout=timeout,
    )  # fmt: skip
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    try:
        with _Deadline(held, deadline):
            conn.request("POST", target, body=body, headers={"Host": parts.netloc, **headers})
            with conn.getresponse() as response:
                return response.status, response.read(4096)
    finally:
        conn.close()


def lookup(host: str, port: int, allow_private: bool, seconds: float) -> str:
    """:func:`_webhooks.resolve` within *seconds*. A lookup cannot be interrupted, so it has
    a thread of its own, which the system resolver's own time limit ends."""
    found: list[Any] = []

    def look() -> None:
        try:
            found.append(_webhooks.resolve(host, port, allow_private))
        except Exception as exc:  # noqa: BLE001 - raised below, in the caller's thread
            found.append(exc)

    thread = threading.Thread(target=look, daemon=True)
    thread.start()
    thread.join(max(0.0, seconds))
    if not found:
        raise TimeoutError("the receiver's name took too long to resolve")
    if isinstance(found[0], Exception):
        raise found[0]
    return found[0]


def checked_post(url: str, host: str, port: int, body: bytes, headers: dict[str, str],
                 allow_private: bool, deadline: float = DEADLINE) -> tuple[int, bytes]:  # fmt: skip
    """Look *host* up, check its addresses and POST, all within *deadline* seconds."""
    end = time.monotonic() + deadline
    address = lookup(host, port, allow_private, deadline)
    return pinned_post(url, address, body, headers, deadline=end - time.monotonic())


__all__ = ["DEADLINE", "TIMEOUT", "checked_post", "lookup", "pinned_post"]
