"""A feed bearer token goes to the one server it is for, and no redirect carries it on."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from opentine import _feed_origin
from opentine._feed import FeedError
from opentine._feed_push import push
from opentine._feed_subscribe import subscribe

HUB, MINE = "https://hub.example.invalid/v1/tenants/a", "https://tine.example.invalid/v1/tenants/b"


class Opener:
    """Records what each request would send; every server is offline."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str | None]] = []

    def __call__(self, request, timeout=None):
        self.sent.append((request.full_url, request.get_header("Authorization")))
        raise OSError("offline")


@pytest.fixture(autouse=True)
def tokens(monkeypatch):
    monkeypatch.setenv("TOK", "secret-a")
    monkeypatch.setenv("OTHER", "secret-b")


def test_one_token_for_several_servers_is_refused_before_any_request(tmp_path):
    opener = Opener()
    with pytest.raises(FeedError) as caught:
        subscribe(tmp_path, [MINE, HUB], token_env="TOK", opener=opener)
    assert caught.value.code == "feed.token-origin" and opener.sent == []


def test_each_token_reaches_only_its_server(tmp_path):
    opener = Opener()
    subscribe(tmp_path, [MINE, HUB, "missing.json"], source_tokens=[f"{MINE}=TOK"], opener=opener)
    assert opener.sent == [(f"{MINE}/feed", "Bearer secret-a"), (f"{HUB}/feed", None)]
    opener = Opener()
    subscribe(tmp_path, [MINE, HUB], source_tokens=["https://tine.example.invalid=TOK",
                                                   f"{HUB}=OTHER"], opener=opener)  # fmt: skip
    assert [auth for _, auth in opener.sent] == ["Bearer secret-a", "Bearer secret-b"]


def test_one_server_with_two_tenants_and_files_takes_token_env(tmp_path):
    opener = Opener()
    other = "https://TINE.example.invalid:443/v1/tenants/c"
    subscribe(tmp_path, [MINE, other, "missing.json"], token_env="TOK", opener=opener)
    assert [auth for _, auth in opener.sent] == ["Bearer secret-a"] * 2


@pytest.mark.parametrize("item", ["TOK", "=TOK", f"{MINE}=", "https://else.example.invalid=TOK",
                                  "http://tine.example.invalid=TOK"])  # fmt: skip
def test_a_source_token_names_a_listed_server(tmp_path, item):
    with pytest.raises(FeedError, match="URL=ENV"):
        subscribe(tmp_path, [MINE], source_tokens=[item], opener=Opener())


def test_a_token_is_not_sent_in_clear(tmp_path):
    opener, plain = Opener(), "http://tine.example.invalid/v1/tenants/b"
    (row,) = subscribe(tmp_path, [plain], token_env="TOK", opener=opener)["sources"]
    assert row["code"] == "feed.token-insecure" and row["ok"] is False
    with pytest.raises(FeedError, match="https"):
        push(plain, b"{}", "TOK", opener=opener)
    assert opener.sent == []
    subscribe(tmp_path, [plain], opener=opener)
    subscribe(tmp_path, ["http://127.0.0.1:9/v1/tenants/b"], token_env="TOK", opener=opener)
    assert [auth for _, auth in opener.sent] == [None, "Bearer secret-a"]


def test_a_redirect_is_not_followed(tmp_path):
    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            hits.append(self.path)
            self.send_response(302)
            self.send_header("Location", f"http://localhost:{self.server.server_address[1]}/next")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_PUT(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers["Content-Length"]))
            self.do_GET()

        def log_message(self, *_args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        (row,) = subscribe(tmp_path, [url], token_env="TOK")["sources"]
        assert row["code"] == "feed.unreachable"
        with pytest.raises(FeedError):
            push(url, b"{}", "TOK")
    finally:
        server.shutdown()
        server.server_close()
    assert hits == ["/feed", "/feed"]


@pytest.mark.parametrize("token, through", [("TOK", []), (None, ["proxy"])])
def test_a_token_for_this_machine_does_not_pass_a_proxy(tmp_path, monkeypatch, token, through):
    hits: list[str] = []

    def serve(name: str) -> HTTPServer:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                hits.append(name)
                self.send_error(404)

            def log_message(self, *_args: object) -> None:
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    hub, proxy = serve("hub"), serve("proxy")
    for name in ("no_proxy", "NO_PROXY", "HTTP_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy.server_address[1]}")
    try:
        subscribe(tmp_path, [f"http://127.0.0.1:{hub.server_address[1]}"], token_env=token)
    finally:
        for server in (hub, proxy):
            server.shutdown()
            server.server_close()
    assert hits == (through or ["hub"])


def test_origins_compare_by_scheme_host_and_port():
    assert _feed_origin.origin("https://A.example.") == _feed_origin.origin(
        "https://a.example:443/x"
    )
    assert _feed_origin.origin("http://a.example") != _feed_origin.origin("https://a.example")
