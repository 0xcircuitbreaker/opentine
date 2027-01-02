"""One tenant's receivers and streams never use up what the other tenants need."""

from __future__ import annotations

import http.client
import socket
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine.remote import _events, _pinned_post, _webhook_delivery, _webhooks
from opentine.remote._pinned_post import pinned_post
from opentine.remote._webhook_delivery import Dispatcher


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


def test_receivers_that_do_not_answer_never_take_every_thread(monkeypatch):
    monkeypatch.setattr(_webhook_delivery, "WORKERS", 0)
    status: dict[str, object] = {}
    now = [0.0]

    def sender(url, *_args):
        found = status.get(url, 204)
        if isinstance(found, Exception):
            now[0] += 2.1
            raise found
        return found

    dispatcher = Dispatcher(Hooks(), sender=sender, base_delay=0.0, clock=lambda: now[0])
    slow = [f"s{n}" for n in range(6)]
    status.update({f"https://{tenant}/": TimeoutError() for tenant in slow})
    for tenant in slow:
        dispatcher(_event(tenant))
    for _ in slow:  # the first attempt of each shows it is slow; its retry is queued
        tenant, job = dispatcher._next()
        dispatcher.deliver(job)
        dispatcher._done(tenant)
    taken = [dispatcher._next() for _ in range(_webhook_delivery.SLOW_WORKERS)]
    dispatcher(_event("acme"))
    assert dispatcher._next()[0] == "acme"  # though four slow ones wait longer
    tenant, job = taken[0]
    status[f"https://{tenant}/"] = 204
    now[0] += 1000
    dispatcher.deliver(job)
    dispatcher._done(tenant)
    assert dispatcher._next()[0] in slow and tenant not in dispatcher._slow


def test_a_connection_that_drops_at_once_does_not_make_a_tenant_slow(monkeypatch):
    monkeypatch.setattr(_webhook_delivery, "WORKERS", 0)
    now, drop = [0.0], [True]

    def sender(_url, *_args):
        if drop.pop() if drop else False:
            raise ConnectionResetError
        return 204

    dispatcher = Dispatcher(Hooks(), sender=sender, base_delay=0.0, clock=lambda: now[0])
    dispatcher._quick["acme"] = 2
    dispatcher(_event("acme"))
    _tenant, job = dispatcher._next()
    dispatcher.deliver(job)
    assert "acme" not in dispatcher._slow and dispatcher._quick["acme"] == 2


class Receivers:
    """A dispatcher without threads, on a clock only its receivers move."""

    def __init__(self, monkeypatch, **options):
        monkeypatch.setattr(_webhook_delivery, "WORKERS", 0)
        self.now, self.takes = 0.0, {}
        self.dispatcher = Dispatcher(
            Hooks(), sender=self._send, base_delay=0.0, clock=lambda: self.now, **options
        )

    def _send(self, url, *_args):
        self.now += self.takes.get(url.removeprefix("https://").strip("/"), 0.1)
        return 200

    def serve(self, *tenants: str) -> None:
        """One event for each, delivered one after the other."""
        for tenant in tenants:
            self.dispatcher(_event(tenant))
            taken, job = self.dispatcher._next()
            assert taken == tenant
            self.dispatcher.deliver(job)
            self.dispatcher._done(taken)


def test_receivers_that_answer_late_count_as_slow(monkeypatch):
    world = Receivers(monkeypatch)
    late = [f"s{n}" for n in range(6)]
    world.takes = dict.fromkeys(late, 18.0)  # each answers 200 just before the deadline
    world.serve("acme", *late)
    for tenant in late:
        world.dispatcher(_event(tenant))
    for _ in range(_webhook_delivery.SLOW_WORKERS):
        assert world.dispatcher._next()[0] in late
    world.dispatcher(_event("acme"))
    assert world.dispatcher._next()[0] == "acme"


def test_one_quick_answer_does_not_make_a_slow_receiver_quick(monkeypatch):
    world = Receivers(monkeypatch)
    world.takes = {"s": 18.0}
    world.serve("s")
    world.takes = {}
    world.serve("s")
    assert "s" in world.dispatcher._slow
    world.now += 18.0 * _webhook_delivery.REST
    world.serve("s")
    assert "s" not in world.dispatcher._slow


def test_tenants_not_yet_delivered_to_leave_a_thread_to_those_known_to_be_quick(monkeypatch):
    world = Receivers(monkeypatch)
    world.serve("acme")
    for n in range(_webhook_delivery.UNPROVEN_WORKERS + 3):
        world.dispatcher(_event(f"new{n}"))
    for _ in range(_webhook_delivery.UNPROVEN_WORKERS):
        assert world.dispatcher._next()[0].startswith("new")
    world.dispatcher(_event("acme"))
    assert world.dispatcher._next()[0] == "acme"


def test_when_every_place_is_taken_the_longest_queue_loses_its_last(monkeypatch):
    monkeypatch.setattr(_webhook_delivery, "MAX_TOTAL", 6)
    dispatcher = Receivers(monkeypatch).dispatcher
    for tenant in ("a", "b", "a", "b", "a", "a"):
        dispatcher(_event(tenant))
    dispatcher(_event("acme"))
    assert [row["outcome"] for row in dispatcher.recent("a")] == ["dropped"]
    assert dispatcher.recent("acme") == [] and len(dispatcher._queues["acme"]) == 1
    for _ in range(9):  # however much they send, acme keeps its place
        dispatcher(_event("a"))
        dispatcher(_event("b"))
    dispatcher(_event("acme"))
    assert dispatcher.recent("acme") == []
    assert {t: len(q) for t, q in dispatcher._queues.items()} == {"a": 2, "b": 2, "acme": 2}
    dispatcher(_event("acme"))  # no longer queue to take from: its own is dropped
    assert [row["outcome"] for row in dispatcher.recent("acme")] == ["dropped"]
    assert dispatcher._total == 6
    while dispatcher._total:
        dispatcher._done(dispatcher._next()[0])
    assert not dispatcher._queues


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


@pytest.mark.parametrize("prefix", [
    b"",
    b"HTTP/1.1 200 OK\r\nContent-Length: 4000\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
    b"HTTP/1.0 200 OK\r\n\r\n",
])  # fmt: skip
def test_a_receiver_that_never_finishes_is_cut_off(prefix):
    listener = socket.create_server(("127.0.0.1", 0))
    stop, finished = threading.Event(), threading.Event()

    def drip() -> None:
        conn, _ = listener.accept()
        with conn:
            try:
                conn.sendall(prefix)
                for _ in range(1000):  # well inside the per-read timeout
                    if stop.wait(0.02):
                        break
                    conn.sendall(b"x")
                else:
                    finished.set()
            except OSError:
                pass

    threading.Thread(target=drip, daemon=True).start()
    url = f"http://127.0.0.1:{listener.getsockname()[1]}/"
    try:
        with pytest.raises((TimeoutError, http.client.HTTPException)):
            pinned_post(url, "127.0.0.1", b"{}", {}, timeout=60, deadline=0.2)
        assert not finished.is_set()
    finally:
        stop.set()
        listener.close()


def test_a_deadline_that_passes_before_there_is_a_connection_still_ends_it():
    held = _pinned_post._Held()
    held.end()
    left, right = socket.socketpair()
    with right, pytest.raises(TimeoutError):
        held.keep(left)
    assert left.fileno() == -1


def test_a_slow_name_lookup_counts_against_the_deadline(monkeypatch):
    release = threading.Event()

    def slow(*_args):
        release.wait(60)
        return "127.0.0.1"

    monkeypatch.setattr(_webhooks, "resolve", slow)
    monkeypatch.setattr(_pinned_post, "pinned_post", lambda *_a, **_k: pytest.fail("connected"))
    try:
        with pytest.raises(TimeoutError, match="resolve"):
            _pinned_post.checked_post("http://a.example/", "a.example", 80, b"", {}, False, 0.05)
    finally:
        release.set()


def test_a_lookup_that_fails_says_why(monkeypatch):
    def refuse(*_args):
        raise ValueError("webhook host resolves to a private address")

    monkeypatch.setattr(_webhooks, "resolve", refuse)
    with pytest.raises(ValueError, match="private"):
        _pinned_post.lookup("a.example", 80, False, 60)


def _open(hub, tenant: str) -> list:
    return list(iter(lambda: hub.open_stream(tenant), None))


def test_one_tenant_cannot_open_every_event_stream():
    hub = _events.EventHub()
    busy = _open(hub, "busy")
    assert len(busy) == _events.MAX_STREAMS_PER_TENANT < _events.MAX_STREAMS
    assert hub.open_stream("acme")
    hub.close_stream(busy.pop())
    hub.close_stream(hub.open_stream("busy"))
    assert hub.open_stream("busy") and hub.open_stream("busy") is None


def test_a_tenant_without_a_stream_takes_one_from_the_tenant_with_the_most():
    from opentine.remote._events_http import _stream

    hub = _events.EventHub()
    both = [stream for tenant in ("x", "y") for stream in _open(hub, tenant)]
    assert len(both) == _events.MAX_STREAMS
    frames = [_stream(hub, s.tenant, 0, False, 3600, 3600, s) for s in both]
    for frame in frames:
        next(frame)
    third = hub.open_stream("acme")
    assert third and [s.ended for s in both].count(True) == 1
    gone = [s.ended for s in both].index(True)
    assert list(frames[gone]) == []  # it ends at once; the others stay open
    assert hub.open_stream(both[gone].tenant) is None  # reconnecting does not take it back
    hub.close_stream(both[gone])  # and its close gives up no slot of another's
    assert third in hub._streams and len(hub._streams) == _events.MAX_STREAMS
    even = [hub.open_stream(f"t{n}") for n in range(9)]
    assert even.count(None) == 4 and len({s.tenant for s in hub._streams}) == 8


def test_one_tenant_cannot_open_every_tail_stream():
    from opentine.remote._tail_http import MAX_STREAMS, TailLimits

    slots = TailLimits()
    refused = [slots.acquire(("busy", f"token:{n}")) for n in range(MAX_STREAMS)]
    assert refused.count(None) == MAX_STREAMS // 2 and slots.acquire(("acme", "ann")) is None
