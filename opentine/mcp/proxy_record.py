"""The recorder behind ``tine mcp-proxy``: JSON-RPC messages in, run steps out.

The relay hands every message it forwards to :meth:`McpRecorder.feed`, which
never blocks: messages go on a bounded queue and are dropped (and counted) when
the queue is full. A worker thread parses them, pairs each request with its
response by JSON-RPC id, redacts the payloads *before* they reach a step (so
the content-addressed step ids hash redacted data only), and saves the run
incrementally so a killed proxy leaves a partial run on disk. A recording
failure is reported and the session carries on; the message leaves a step that says
``unrecorded``, and the run is not ``complete``.
"""

from __future__ import annotations

import codecs
import json
import queue
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from pathlib import Path
from typing import Any

from opentine import _safe_write
from opentine._assurance import proxy_marker, witness_save
from opentine._v4_values import mark_lenient
from opentine.core import Run, RunStatus, StepKind
from opentine.mcp import tool_pins as _mcp_tool_pins
from opentine.redaction import redact_text, redact_value

#: The most of one message kept for the recorder; the relay still forwards every byte.
MAX_MESSAGE = 16 * 1024 * 1024
#: Messages waiting for the worker, and requests waiting for their response.
MAX_QUEUE, MAX_PENDING = 1024, 4096
#: The least time between two incremental saves.
SAVE_INTERVAL = 0.2
CLIENT, SERVER = "client", "server"
#: The relay's own word for an answer it passed on and could not read.
UNREADABLE = "opentine_unreadable"
#: Steps that stand for something the run does not hold, or not as the message it was.
_LOST = frozenset({UNREADABLE, "opentine_unparsed", "opentine_oversize"})


def _key(sender: str, ident: Any) -> str:
    return sender + ":" + json.dumps(ident, sort_keys=True)


def _plain(value: Any) -> str:
    """*value* as short text that any run can hold."""
    return redact_text(str(value).encode("utf-8", "replace").decode("utf-8"))[:200]


class McpRecorder:
    def __init__(
        self,
        output: Path,
        command: list[str],
        transport: str,
        report: Callable[[str], Any] = lambda message: None,
    ) -> None:
        self.output, self.transport, self._report = output, transport, report
        shown = redact_value(list(command))
        self.run = Run(user_prompt=" ".join(shown))
        self.run.metadata["mcp_proxy"] = {"command": shown, "transport": transport}
        self.run.metadata["capture"] = proxy_marker("mcp-proxy")  # checked at verify time
        mark_lenient(self.run)
        self.dropped = self.steps = self.failed = 0
        self.pins = _mcp_tool_pins.ToolPins()  # 0.88: tools/list pin, tool_def_digest
        self.witnessed = False
        self._queue: queue.Queue[tuple[str, bytes, float] | None] = queue.Queue(MAX_QUEUE)
        self._pending: OrderedDict[str, tuple[dict[str, Any], float]] = OrderedDict()
        self._dirty, self._saved_at = False, 0.0
        self._worker = threading.Thread(target=self._work, daemon=True)
        self._worker.start()

    def feed(self, sender: str, raw: bytes, oversize: bool = False) -> None:
        """Queue one message *sender* sent; never blocks the relay."""
        if oversize:
            raw = json.dumps({"opentine_oversize": True}).encode()
        try:
            self._queue.put_nowait((sender, raw, time.monotonic()))
        except queue.Full:
            self.dropped += 1

    def close(self, code: int) -> Run:
        """Drain the queue, record unanswered requests, and save the final run."""
        self._queue.put(None)
        self._worker.join()
        for request, started in list(self._pending.values()):
            self._step(request, None, started, time.monotonic())
        self._pending.clear()
        meta = self.run.metadata["mcp_proxy"]
        meta.update(
            exit_code=code, dropped=self.dropped, complete=not (self.failed or self.dropped)
        )
        if self.failed:
            meta["unrecorded"] = self.failed
        self.run.status = RunStatus.completed if code == 0 else RunStatus.failed
        self._save()
        # The finished run is signed with the proxy key: what lifts it to T2.
        self.witnessed = witness_save(self.run, self.output)
        return self.run

    def _work(self) -> None:
        while True:
            try:
                item = self._queue.get(timeout=SAVE_INTERVAL)
            except queue.Empty:
                item = ()  # type: ignore[assignment]
            if item is None:
                return
            try:
                if item:
                    self._handle(*item)
                if self._dirty and time.monotonic() - self._saved_at >= SAVE_INTERVAL:
                    self._save()
            except Exception as exc:  # noqa: BLE001 - recording never breaks the session
                self._report(f"mcp-proxy: recording failed: {redact_text(str(exc))}")

    def _handle(self, sender: str, raw: bytes, now: float) -> None:
        try:
            # Clients skip a byte order mark; duplicate keys are kept for the digest.
            message = _mcp_tool_pins.loads(raw.removeprefix(codecs.BOM_UTF8))
        except (UnicodeDecodeError, ValueError, RecursionError):
            message = {"opentine_unparsed": raw[:4096].decode("utf-8", "replace")}
        for item in message if isinstance(message, list) else [message]:
            whole = item if isinstance(item, dict) else {"opentine_unparsed": str(item)[:4096]}
            self._message(sender, whole, now)

    def _message(self, sender: str, item: dict[str, Any], now: float) -> None:
        peer = SERVER if sender == CLIENT else CLIENT
        if "method" in item and "id" in item:  # a request: wait for its response
            self._pending[_key(sender, item["id"])] = ({**item, "_sender": sender}, now)
            while len(self._pending) > MAX_PENDING:
                request, started = self._pending.popitem(last=False)[1]
                self._step(request, None, started, now)
        elif "method" in item:  # a notification
            self._step({**item, "_sender": sender}, None, now, now)
        elif "id" in item:  # a response to the peer's request
            found = self._pending.pop(_key(peer, item["id"]), None)
            if found is None:
                found = ({"method": "(unmatched response)", "_sender": peer}, now)
            self._step(found[0], item, found[1], now)
        else:
            self.failed += not _LOST.isdisjoint(item)
            self._step({"method": "(unrecognised message)", "_sender": sender}, item, now, now)

    def _step(self, request: dict[str, Any], reply: Any, started: float, ended: float) -> None:
        try:
            self._record(request, reply, started, ended)
        except Exception as exc:  # noqa: BLE001 - a run cannot hold every JSON value
            self.failed += 1
            self._report(f"mcp-proxy: a message could not be recorded: {_plain(exc)}")
            self._placeholder(request, max(0.0, ended - started))
        self.steps += 1
        self._dirty = True

    def _placeholder(self, request: dict[str, Any], duration: float) -> None:
        """A step in place of a message the run cannot hold (an unpaired surrogate, NaN)."""
        method, ident = _plain(request.get("method", "")), request.get("id")
        params: Any = request.get("params")
        params = params if isinstance(params, dict) else {}
        inputs = {"method": method, "from": request.get("_sender"), "transport": self.transport}
        if isinstance(ident, int | str):
            inputs["id"] = _plain(ident) if isinstance(ident, str) else ident
        info = {"name": _plain(params.get("name") or method), "type": "mcp", "method": method}
        self.run.add_step(StepKind.tool, inputs, outputs={"unrecorded": True},
                          duration=duration, tool_info=info)  # fmt: skip

    def _record(self, request: dict[str, Any], reply: Any, started: float, ended: float) -> None:
        method = str(request.get("method", ""))
        inputs = {
            "method": method,
            "params": request.get("params"),
            "from": request.get("_sender"),
            "transport": self.transport,
        }
        if "id" in request:
            inputs["id"] = request["id"]
        reply = reply if isinstance(reply, dict) else {}
        outputs = {"result": reply["result"]} if "result" in reply else {}
        if not reply and not method.startswith("notifications/") and "id" in request:
            outputs = {"unanswered": True}
        if reply and "result" not in reply and "error" not in reply:
            outputs = {"message": reply}
        error = reply.get("error") if isinstance(reply.get("error"), dict) else None
        params = request.get("params") if isinstance(request.get("params"), dict) else {}
        name = params.get("name") or params.get("uri") or method
        info = {"name": redact_text(str(name)), "type": "mcp", "method": method}
        info.update(self._tool_defs(method, request, reply))
        self.run.add_step(
            StepKind.tool,
            redact_value(inputs),
            outputs=redact_value(outputs),
            duration=max(0.0, ended - started),
            tool_info=info,
            error=redact_value(error) if error else None,
        )

    def _tool_defs(self, method: str, request: dict[str, Any], reply: dict[str, Any]) -> dict:
        """0.88: pin ``tools/list``; ``tool_def_digest`` and advisories on ``tools/call``."""
        if request.get("_sender") != CLIENT:
            return {}
        result = reply.get("result") if isinstance(reply.get("result"), dict) else {}
        out: dict[str, Any] = {}
        meta = result.get("_meta")
        server = meta.get("io.modelcontextprotocol/serverInfo") if isinstance(meta, dict) else None
        if isinstance(server, dict):
            out["server_info"] = redact_value(server)
        if method == "tools/list" and "result" in reply:
            changes = self.pins.listed(request.get("params"), result, self.steps)
            for tool in result.get("tools") or []:
                if isinstance(tool, dict) and redact_value(tool) != tool:
                    self.pins.redacted.add(redact_text(str(tool.get("name"))))
            if changes:
                out["advisory"] = _mcp_tool_pins.CHANGED
                out["tool_def_changes"] = redact_value(changes)
            self.run.metadata["mcp_proxy"]["tool_defs"] = redact_value(self.pins.summary())
        elif method == "tools/call":
            params = request.get("params") if isinstance(request.get("params"), dict) else {}
            digest, code = self.pins.call(params.get("name"))
            out["tool_def_digest"] = digest
            if code:
                out["advisory"] = code
        return out

    def _save(self) -> None:
        _safe_write.make_dir(self.output.parent)
        self.run.save(self.output)
        self._dirty, self._saved_at = False, time.monotonic()


__all__ = ["CLIENT", "MAX_MESSAGE", "SERVER", "UNREADABLE", "McpRecorder"]
