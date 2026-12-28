"""Webhook delivery: a signed POST per (registration, event), retried with backoff (0.45.1).

:data:`WORKERS` daemon threads drain one time-ordered queue per tenant, taking tenants in
turn and never two deliveries of one tenant at once, and an attempt has 20 seconds in all
(:mod:`opentine.remote._pinned_post`): a slow receiver holds up its own tenant only, and
tenants whose receivers do not answer share :data:`SLOW_WORKERS` of the threads. A
delivery is answered by any 2xx; 408, 429 and 5xx (and connection errors) are retried
after ``base * 2**attempt`` seconds (1, 2, 4, 8 s by default) for :data:`ATTEMPTS`
attempts in all, re-signing the timestamp each time; any other status gives
up at once. A tenant's queue holds at most :data:`MAX_QUEUE` deliveries (all of them,
:data:`MAX_TOTAL`); beyond that new ones are dropped, counted (``dropped``) and logged.
Redirects are never followed. The last :data:`MAX_LOG` outcomes of a tenant are kept for
``GET webhooks``.
"""

from __future__ import annotations

import heapq
import http.client
import itertools
import threading
import time
import uuid
from collections import OrderedDict, deque
from typing import Any

from opentine import _webhook_sig
from opentine.remote._pinned_post import checked_post
from opentine.remote._webhooks import Webhooks, check_url

ATTEMPTS = 5
MAX_QUEUE = 1000
MAX_TOTAL = 20_000
MAX_LOGS = 1024  # tenants whose outcomes are kept
WORKERS = 4
SLOW_WORKERS = 2  # of them, for tenants whose receiver last gave no answer
MAX_LOG = 100
RETRY = frozenset({408, 429})


def post(url: str, body: bytes, headers: dict[str, str], allow_private: bool) -> int:
    _, host, port = check_url(url, allow_private)
    return checked_post(url, host, port, body, headers, allow_private)[0]


class Dispatcher:
    def __init__(self, hooks: Webhooks, *, base_delay: float = 1.0, sender=post):
        self.hooks = hooks
        self.base_delay = base_delay
        self.sender = sender
        self.dropped = 0
        self._logs: OrderedDict[str, deque[dict[str, Any]]] = OrderedDict()
        self._queues: OrderedDict[str, list[tuple[float, int, dict[str, Any]]]] = OrderedDict()
        self._busy: set[str] = set()
        self._slow: set[str] = set()  # tenants whose last attempt got no answer
        self._order = itertools.count()
        self._cond = threading.Condition()  # reentrant: _push logs under it
        self._threads = 0

    @property
    def log(self) -> list[dict[str, Any]]:
        with self._cond:
            return [row for rows in self._logs.values() for row in rows]

    def recent(self, tenant: str) -> list[dict[str, Any]]:
        with self._cond:
            return list(self._logs.get(tenant, ()))

    def _logged(self, tenant: str, row: dict[str, Any]) -> None:
        with self._cond:
            self._logs.setdefault(tenant, deque(maxlen=MAX_LOG)).append(row)
            self._logs.move_to_end(tenant)
            while len(self._logs) > MAX_LOGS:
                self._logs.popitem(last=False)

    def __call__(self, event: dict[str, Any]) -> None:
        """An :class:`EventHub` listener: queue one delivery per matching registration."""
        for hook in self.hooks.list(event["tenant"]):
            if event["kind"] in hook.get("kinds", ()):
                payload = {"delivery": str(uuid.uuid4()), "event": event, "webhook": hook["id"]}
                payload["format"] = _webhook_sig.FORMAT
                self._push(0.0, {"attempt": 0, "payload": payload, "url": hook["url"]})

    def _push(self, delay: float, job: dict[str, Any]) -> None:
        payload = job["payload"]
        tenant = payload["event"]["tenant"]
        with self._cond:
            queue = self._queues.setdefault(tenant, [])
            if len(queue) >= MAX_QUEUE or sum(map(len, self._queues.values())) >= MAX_TOTAL:
                self.dropped += 1
                self._logged(tenant, {"attempt": job["attempt"], "delivery": payload["delivery"],
                                      "outcome": "dropped", "status": "queue full",
                                      "webhook": payload["webhook"]})  # fmt: skip
                return
            heapq.heappush(queue, (time.monotonic() + delay, next(self._order), job))
            if self._threads < WORKERS:
                self._threads += 1
                threading.Thread(target=self._run, daemon=True).start()
            self._cond.notify()

    def _next(self) -> tuple[str, dict[str, Any]]:
        """The next due delivery of the tenant served longest ago that has none running."""
        with self._cond:
            while True:
                now, soonest = time.monotonic(), None
                crowded = len(self._busy & self._slow) >= SLOW_WORKERS
                for tenant, queue in self._queues.items():
                    if tenant in self._busy or not queue or (crowded and tenant in self._slow):
                        continue
                    due = queue[0][0] - now
                    if due <= 0:
                        job = heapq.heappop(queue)[2]
                        self._queues.move_to_end(tenant)
                        self._busy.add(tenant)
                        return tenant, job
                    soonest = due if soonest is None else min(soonest, due)
                self._cond.wait(soonest)

    def _done(self, tenant: str) -> None:
        with self._cond:
            self._busy.discard(tenant)
            if not self._queues.get(tenant):
                self._queues.pop(tenant, None)
            self._cond.notify_all()

    def _run(self) -> None:
        while True:
            tenant, job = self._next()
            try:
                self.deliver(job)
            except Exception:  # noqa: BLE001 - one bad delivery never stops the thread
                self.dropped += 1
            finally:
                self._done(tenant)

    def deliver(self, job: dict[str, Any]) -> None:
        payload = job["payload"]
        body = _webhook_sig.canonical_body(payload)
        headers = {"Content-Type": "application/json", "User-Agent": "opentine-webhook/1"}
        headers[_webhook_sig.HEADER] = _webhook_sig.sign(self.hooks.key, body)
        headers[_webhook_sig.DELIVERY_HEADER] = payload["delivery"]
        try:
            status: int | str = self.sender(job["url"], body, headers, self.hooks.allow_private)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            status = type(exc).__name__
        ok = isinstance(status, int) and 200 <= status < 300
        retry = not ok and (not isinstance(status, int) or status in RETRY or status >= 500)
        attempt = job["attempt"] + 1
        with self._cond:
            if isinstance(status, int):
                self._slow.discard(payload["event"]["tenant"])
            elif len(self._slow) < MAX_LOGS:
                self._slow.add(payload["event"]["tenant"])
        outcome = "delivered" if ok else "retrying" if retry and attempt < ATTEMPTS else "failed"
        self._logged(
            payload["event"]["tenant"],
            {
                "attempt": attempt,
                "delivery": payload["delivery"],
                "outcome": outcome,
                "status": status,
                "webhook": payload["webhook"],
            },
        )
        if outcome == "retrying":
            self._push(self.base_delay * 2 ** (attempt - 1), {**job, "attempt": attempt})


def attach(hub: Any, hooks: Webhooks, **options: Any) -> Dispatcher:
    dispatcher = Dispatcher(hooks, **options)
    hooks.dispatcher = dispatcher
    hub.subscribe(dispatcher)
    return dispatcher


__all__ = ["ATTEMPTS", "Dispatcher", "attach", "post"]
