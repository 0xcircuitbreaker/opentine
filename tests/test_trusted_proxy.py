"""Behind a reverse proxy, login backoff is counted per client, not for the proxy."""

from __future__ import annotations

import io
import socket
import threading
import time

import pytest

from opentine.remote import Identity, LocalKeyProvider, StaticTokenIdentityProvider, server
from opentine.remote._trusted_proxy import behind, client, networks

PROXIES = networks(["10.0.0.1", "10.1.0.0/16", "fd00::/8"])


@pytest.mark.parametrize(
    ("peer", "header", "expected"),
    [
        ("10.0.0.1", "203.0.113.7", "203.0.113.7"),
        ("10.0.0.1", "198.51.100.1, 203.0.113.7", "203.0.113.7"),  # the left one is a claim
        ("10.0.0.1", "203.0.113.7, 10.1.2.3", "203.0.113.7"),  # two proxies in a row
        ("10.0.0.1", "10.1.2.4,10.1.2.3", "10.1.2.4"),
        ("::ffff:10.0.0.1", "2001:db8::1", "2001:db8::1"),
        ("10.0.0.1", "203.0.113.7, unknown", "10.0.0.1"),
        ("10.0.0.1", "203.0.113.7:51234", "203.0.113.7"),  # some proxies add the port
        ("10.0.0.1", "[2001:db8::1]:443", "2001:db8::1"),
        ("10.0.0.1", "[2001:db8::1]", "2001:db8::1"),
        ("10.0.0.1", "203.0.113.7:1, 10.1.2.3:443", "203.0.113.7"),
        ("10.0.0.1", "203.0.113.7:x", "10.0.0.1"),
        ("10.0.0.1", "[203.0.113.7]:443", "10.0.0.1"),
        ("10.0.0.1", "203.0.113.7:443:443", "10.0.0.1"),
        ("10.0.0.1", "2001:db8::1:443", "2001:db8::1:443"),  # without brackets it is no port
        ("192.0.2.9", "203.0.113.7", "192.0.2.9"),  # not a trusted proxy
        ("", "203.0.113.7", ""),
    ],
)
def test_the_client_is_the_last_address_that_is_no_trusted_proxy(peer, header, expected):
    assert client(peer, header, PROXIES) == expected


@pytest.mark.parametrize("entry", ["[" + ":" * 60_000, "[" + "[:" * 30_000, "9" * 60_000],
                         ids=["colons", "brackets", "digits"])  # fmt: skip
def test_a_long_entry_takes_no_time(entry):
    started = time.perf_counter()
    for _ in range(20):
        assert client("10.0.0.1", entry, PROXIES) == "10.0.0.1"
    assert time.perf_counter() - started < 5


def _status(app, token: str, **headers: str) -> int:
    environ = {"CONTENT_LENGTH": "0", "PATH_INFO": "/v1/tenants/acme/refs",
               "REMOTE_ADDR": "10.0.0.1", "REQUEST_METHOD": "GET",
               "HTTP_AUTHORIZATION": f"Bearer {token}",
               "wsgi.input": io.BytesIO(), **headers}  # fmt: skip
    seen: list[str] = []
    b"".join(app(environ, lambda status, _headers: seen.append(status)))
    return int(seen[0].split()[0])


def test_one_clients_failures_do_not_lock_out_the_others(tmp_path):
    people = StaticTokenIdentityProvider({"good": Identity("ann", "acme", ("reader",))})
    app = server.reference_app(tmp_path / "remote", keys=LocalKeyProvider(b"k" * 32),
                               identities=people)  # fmt: skip
    wrapped = behind(app, PROXIES)
    for _ in range(8):
        last = _status(wrapped, "bad", HTTP_X_FORWARDED_FOR="203.0.113.7")
    assert last == 429
    assert _status(wrapped, "good", HTTP_X_FORWARDED_FOR="203.0.113.8") == 200
    claimed = "203.0.113.8, 203.0.113.7"  # naming another client does not help
    assert _status(wrapped, "good", HTTP_X_FORWARDED_FOR=claimed) == 429
    assert behind(app, []) is app


def test_a_bad_proxy_address_is_refused():
    with pytest.raises(SystemExit, match="--trusted-proxy"):
        networks(["10.0.0.1/8"])


@pytest.mark.parametrize("names", [("X-Forwarded-For", "X_Forwarded_For"),
                                   ("X_Forwarded_For", "X-Forwarded-For"),
                                   ("x-forwarded-for", "X-Forwarded_For")])  # fmt: skip
def test_a_header_spelled_with_an_underscore_never_reaches_the_app(names):
    from wsgiref.simple_server import make_server

    from opentine.remote._http_server import TimeoutRequestHandler

    seen: list[str | None] = []

    def app(environ, start):
        seen.append(environ.get("HTTP_X_FORWARDED_FOR"))
        start("200 OK", [("Content-Length", "0")])
        return [b""]

    values = {name: "198.51.100.1" if "_" in name else "203.0.113.7" for name in names}
    lines = "".join(f"{name}: {value}\r\n" for name, value in values.items())
    with make_server("127.0.0.1", 0, app, handler_class=TimeoutRequestHandler) as http:
        thread = threading.Thread(target=http.handle_request)
        thread.start()
        with socket.create_connection(http.server_address, timeout=30) as raw:
            raw.sendall(f"GET / HTTP/1.0\r\n{lines}\r\n".encode())
            while raw.recv(4096):
                pass
        thread.join(30)
    assert seen == ["203.0.113.7"]
