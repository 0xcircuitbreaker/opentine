"""One tenant's receivers and streams never use up what the other tenants need."""

from __future__ import annotations

import http.client
import socket
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine.remote import _events, _webhook_delivery
from opentine.remote._webhook_delivery import Dispatcher, pinned_post


class Hooks:
    allow_private = False
    key = Ed25519PrivateKey.generate()

    def list(self, tenant):
        return [{"id": f"wh_{tenant}", "kinds": ["run.created"], "url": f"https://{tenant}/"}]


def _event(tenant: str) -> dict:
    return {"kind": "run.created", "tenant": tenant, "id": "e-1"}


def test_a_stuck_receiver_holds_up_its_own_tenant_only():
    release, served, running = threading.Event(), threading.Event(), []
    lock, seen = threading.Lock(), []

    def sender(url, *_args):
        with lock:
            running.append(url)
            seen.append(running.count(url))
        try:
            if "slow" in url:
                release.wait(60)
            else:
                served.set()
        finally:
            with lock:
                running.remove(url)
        return 204

    dispatcher = Dispatcher(Hooks(), sender=sender)
    for _ in range(_webhook_delivery.WORKERS * 3):
        dispatcher(_event("slow"))
    dispatcher(_event("acme"))
    try:
        assert served.wait(60)
        assert not release.is_set() and max(seen) == 1  # one delivery per tenant at a time
    finally:
        release.set()


def test_a_full_queue_drops_only_that_tenants_events(monkeypatch):
    monkeypatch.setattr(_webhook_delivery, "MAX_QUEUE", 3)
    monkeypatch.setattr(_webhook_delivery, "WORKERS", 0)
    dispatcher = Dispatcher(Hooks())
    for _ in range(5):
        dispatcher(_event("busy"))
    dispatcher(_event("acme"))
    assert dispatcher.dropped == 2
    assert [row["outcome"] for row in dispatcher.recent("busy")] == ["dropped"] * 2
    assert dispatcher.recent("acme") == []
    assert dispatcher._next()[0] == "busy" and dispatcher._next()[0] == "acme"
    dispatcher._done("busy")
    assert dispatcher._next()[0] == "busy"


def test_tenants_take_turns(monkeypatch):
    monkeypatch.setattr(_webhook_delivery, "WORKERS", 0)
    dispatcher = Dispatcher(Hooks())
    for tenant in ("a", "a", "a", "b", "b", "c"):
        dispatcher(_event(tenant))
    order = []
    for _ in range(6):
        tenant, _job = dispatcher._next()
        order.append(tenant)
        dispatcher._done(tenant)
    assert "".join(order) == "abcaba"


def test_an_outcome_log_is_kept_per_tenant(monkeypatch):
    monkeypatch.setattr(_webhook_delivery, "WORKERS", 0)
    dispatcher = Dispatcher(Hooks(), sender=lambda *_: 204)
    dispatcher(_event("acme"))
    for _ in range(_webhook_delivery.MAX_LOG + 5):
        dispatcher(_event("busy"))
    for _ in range(_webhook_delivery.MAX_LOG + 6):
        tenant, job = dispatcher._next()
        dispatcher.deliver(job)
        dispatcher._done(tenant)
    assert len(dispatcher.recent("busy")) == _webhook_delivery.MAX_LOG
    assert [row["outcome"] for row in dispatcher.recent("acme")] == ["delivered"]


@pytest.mark.parametrize("prefix", [b"", b"HTTP/1.1 200 OK\r\nContent-Length: 4000\r\n\r\n"])
def test_a_receiver_that_never_finishes_is_cut_off(prefix):
    listener = socket.create_server(("127.0.0.1", 0))
    stop = threading.Event()

    def drip() -> None:
        conn, _ = listener.accept()
        with conn:
            try:
                conn.sendall(prefix)
                while not stop.wait(0.02):  # well inside the per-read timeout, for ever
                    conn.sendall(b"x")
            except OSError:
                pass

    threading.Thread(target=drip, daemon=True).start()
    url = f"http://127.0.0.1:{listener.getsockname()[1]}/"
    try:
        with pytest.raises((TimeoutError, http.client.HTTPException)):
            pinned_post(url, "127.0.0.1", b"{}", {}, timeout=60, deadline=0.2)
    finally:
        stop.set()
        listener.close()


def test_one_tenant_cannot_open_every_event_stream():
    hub = _events.EventHub()
    opened = 0
    while hub.open_stream("busy"):
        opened += 1
    assert opened == _events.MAX_STREAMS_PER_TENANT < _events.MAX_STREAMS
    assert hub.open_stream("acme")
    hub.close_stream("busy")
    assert hub.open_stream("busy")
    for _ in range(opened):
        hub.close_stream("busy")
    assert list(hub._streaming) == ["acme"]
