"""0.91.1: a server's port is its own, and a stopped test server answers or refuses.

On Windows ``http.server`` sets ``SO_REUSEADDR``, which there lets a second
socket bind a port another one listens on; a connect can then land on a
listener nobody serves (a test server ``shutdown()`` but never closed), and the
client's read times out -- main CI saw ``httpx.ReadTimeout`` on
test_052's malformed-import cases that way. The servers now bind with
``SO_EXCLUSIVEADDRUSE`` there and never ``SO_REUSEADDR``.
"""

from __future__ import annotations

import socket
import sys

import httpx
import pytest

from opentine.remote._http_server import ThreadingWSGIServer, TimeoutRequestHandler
from tests.test_050_leave_service import _serve


def _app(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"ok"]


class _Recorder:
    def __init__(self):
        self.options = []

    def setsockopt(self, level, name, value):
        self.options.append((level, name, value))

    def bind(self, address):
        pass

    def getsockname(self):
        return ("127.0.0.1", 1)


def test_on_windows_the_bind_is_exclusive_and_never_reuses(monkeypatch):
    monkeypatch.setattr(socket, "SO_EXCLUSIVEADDRUSE", -5, raising=False)
    server = ThreadingWSGIServer(("127.0.0.1", 0), TimeoutRequestHandler, bind_and_activate=False)
    real, server.socket = server.socket, _Recorder()
    try:
        server.server_bind()
        names = [name for _, name, _ in server.socket.options]
        assert -5 in names and socket.SO_REUSEADDR not in names
    finally:
        real.close()


def test_a_second_server_cannot_take_a_listening_port():
    # Linux and macOS refuse a second bind on a LISTEN port whatever the options,
    # so there only the Windows branch below checks the product's bind options;
    # test_on_windows_the_bind_is_exclusive_and_never_reuses guards it everywhere.
    first = ThreadingWSGIServer(("127.0.0.1", 0), TimeoutRequestHandler)
    try:
        if sys.platform == "win32":
            opts = first.socket.getsockopt
            assert opts(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE) == 1
            assert opts(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 0
        with pytest.raises(OSError):
            ThreadingWSGIServer(("127.0.0.1", first.server_port), TimeoutRequestHandler)
    finally:
        first.server_close()


def test_a_stopped_test_server_refuses_rather_than_hangs(tmp_path):
    httpd, url, _ = _serve(tmp_path / "srv")
    assert httpx.get(url + "/v1/capabilities", timeout=10).status_code == 200
    httpd.shutdown()
    httpd.server_close()
    with pytest.raises(httpx.ConnectError):
        httpx.get(url + "/v1/capabilities", timeout=10)
