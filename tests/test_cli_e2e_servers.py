"""The commands that serve until they are stopped: started, asked once, then interrupted."""

from __future__ import annotations

import base64
import json
import re
import socketserver
import threading
import urllib.request

import pytest

from opentine import _ingest_http
from tests import monitor_ledger_helpers as ledger
from tests import test_cli_e2e_local as local
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.test_cli_e2e_local import tine

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")


repo = local.repo


def _ask(url: str, data: bytes | None = None, headers: dict | None = None) -> bytes:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(urllib.request.Request(url, data, headers or {}), timeout=60) as reply:
        return reply.read()


@pytest.fixture
def interrupted(monkeypatch):
    """Serve on a thread while *ask* runs, then end the command as Ctrl-C does."""
    real, answers = socketserver.BaseServer.serve_forever, []

    def arm(ask) -> list[bytes]:
        def serve(server, *args) -> None:
            thread = threading.Thread(target=real, args=(server,), daemon=True)
            thread.start()
            try:
                answers.append(ask(f"http://127.0.0.1:{server.server_address[1]}"))
            finally:
                server.shutdown()
                thread.join()
            raise KeyboardInterrupt

        monkeypatch.setattr(socketserver.BaseServer, "serve_forever", serve)
        return answers

    return arm


def test_ui_serves_the_viewer_until_interrupted(repo, capsys, interrupted):
    answers = interrupted(lambda url: _ask(url + "/"))
    out = tine(capsys, "ui")
    assert "serving http://127.0.0.1:" in out and b"<html" in answers[0].lower()


def test_serve_answers_its_capabilities_until_interrupted(
    repo, capsys, interrupted, monkeypatch, tmp_path
):
    monkeypatch.setenv("TINE_KMS_KEY", base64.b64encode(b"k" * 32).decode())
    monkeypatch.setenv("TINE_REMOTE_TOKEN", "t" * 40)
    answers = interrupted(lambda url: _ask(url + "/v1/capabilities"))
    out = tine(capsys, "serve", "--root", tmp_path / "srv", "--insecure-dev", "--port", "0")
    assert "listening on http://" in out
    assert "pack_formats" in json.loads(answers[0])


def test_a_witness_publishes_its_key_until_interrupted(
    repo, capsys, interrupted, monkeypatch, tmp_path
):
    from tests.test_transparency import _log, _vkey

    answers = interrupted(lambda url: _ask(url + "/keys"))
    out = tine(capsys, "trust", "witness", "serve", "--log-vkey", _vkey(_log(tmp_path, 2)),
               "--name", "w.example", "--key-file", "k.key", "--listen", "127.0.0.1:0",
               "--state", tmp_path / "state")  # fmt: skip
    assert "listening on http://127.0.0.1:" in out and b"w.example" in answers[0]


def test_ingest_serve_signs_a_posted_batch_until_interrupted(tmp_path, monkeypatch, capsys):
    store = ledger.repo_fixture.__wrapped__(tmp_path, monkeypatch)
    real, seen = _ingest_http.start, []

    class Interrupted(threading.Event):
        def wait(self, timeout=None):
            raise KeyboardInterrupt

    def start(*args, **kwargs):
        server = real(*args, **kwargs)
        url = f"http://127.0.0.1:{server.server_address[1]}{_ingest_http.ROUTE}"
        body = ledger.lines([ledger.event("ls")])
        seen.append(json.loads(_ask(url, body, {"Content-Type": "application/x-ndjson"})))
        monkeypatch.setattr(threading, "Event", Interrupted)
        return server

    monkeypatch.setattr(_ingest_http, "start", start)
    out = tine(capsys, "ingest", "serve", "--stream", "rl", "--key-file", "runner.key", "--port",
               "0", "--repo", store.path.parent)  # fmt: skip
    monkeypatch.undo()
    assert re.search(r"ingest: http://127\.0\.0\.1:\d+/v1/ingest", out)
    assert seen[0]["captured"] == 1 and seen[0]["seq"] == 0
