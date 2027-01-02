"""The localhost reverse proxy behind ``tine record``: forward, stream back, capture.

Stdlib only. Each provider gets a path prefix (``/openai/...``); the child's SDK
is pointed there through its own base-URL variable, and the proxy forwards the
rest of the path to the upstream that variable named before (or the provider's
public default). Bytes go back to the child unchanged, SSE included, while a
bounded copy is kept for the recorder. Request bodies over ``MAX_CAPTURE`` and
requests naming a non-loopback Host or Origin are refused before anything is read.
Request and response *headers* are never
captured, so an ``Authorization`` or ``x-api-key`` cannot reach the run.
"""

from __future__ import annotations

import http.client
import json
import os
import threading
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from opentine._http_guard import GuardedHandler, LingeringGuardedServer
from opentine._otlp_http import LOOPBACK_NAMES, _host_name

#: name -> (base-URL env vars, public default, provider, wire dialect).
UPSTREAMS: dict[str, tuple[tuple[str, ...], str, str, str]] = {
    "openai": (
        ("OPENAI_BASE_URL", "OPENAI_API_BASE"), "https://api.openai.com/v1", "openai", "openai"
    ),
    "anthropic": (("ANTHROPIC_BASE_URL",), "https://api.anthropic.com", "anthropic", "anthropic"),
    "deepseek": (("DEEPSEEK_BASE_URL",), "https://api.deepseek.com", "deepseek", "openai"),
    "xai": (("XAI_BASE_URL",), "https://api.x.ai/v1", "xai", "openai"),
    "gemini": (
        ("GOOGLE_GEMINI_BASE_URL", "GEMINI_BASE_URL"),
        "https://generativelanguage.googleapis.com", "google", "gemini",
    ),
    # No public default: an Azure resource is always the child's own endpoint.
    "azure": (("AZURE_OPENAI_ENDPOINT",), "", "foundry", "openai"),
}  # fmt: skip

_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
    "trailers", "transfer-encoding", "upgrade", "host", "content-length", "accept-encoding",
}  # fmt: skip
#: The call-role tag (judge, scorer) read by a budget gate and not forwarded under one.
ROLE_HEADER = "x-opentine-call-role"
#: The most of one exchange kept for the recorder; the child still gets every byte.
MAX_CAPTURE = 16 * 1024 * 1024


def upstream_bases(
    environ: dict[str, str], overrides: dict[str, str] | None = None
) -> dict[str, str]:
    """Where each provider's calls go: ``--upstream``, the child's setting, the default."""
    bases = {}
    for name, (variables, default, _, _) in UPSTREAMS.items():
        found = next((environ[v] for v in variables if environ.get(v)), default)
        bases[name] = (overrides or {}).get(name, found).rstrip("/")
    return bases


def parse_upstreams(values: list[str]) -> dict[str, str]:
    """``--upstream NAME=URL`` values as a mapping; a ``ValueError`` names a bad one."""
    out = {}
    for value in values:
        name, sep, url = value.partition("=")
        if not sep or name not in UPSTREAMS:
            raise ValueError(f"--upstream wants NAME=URL with NAME one of {', '.join(UPSTREAMS)}")
        if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).netloc:
            raise ValueError(f"--upstream {name}: {url!r} is not an http(s) URL")
        out[name] = url
    return out


def child_env(
    environ: dict[str, str], port: int, bases: dict[str, str] | None = None
) -> dict[str, str]:
    """The child's environment, each provider's base URL pointed at the proxy.

    A provider with nowhere to forward to (Azure with no endpoint) is left unset,
    so the child's SDK does not think it was configured."""
    env = dict(environ)
    for name, (variables, _, _, _) in UPSTREAMS.items():
        if bases is not None and not bases.get(name):
            continue
        for variable in variables:
            env[variable] = f"http://127.0.0.1:{port}/{name}"
    return env


class _Handler(GuardedHandler):
    server: RecordingServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib name
        return

    def _proxy(self) -> None:
        name, _, rest = self.path.lstrip("/").partition("/")
        if name not in UPSTREAMS:
            self.send_error(404, "unknown provider prefix")
            return
        # A loopback-only proxy: a foreign Host (DNS rebinding) or any web Origin
        # could otherwise put attacker-chosen exchanges into the recorded run.
        origin = self.headers.get("Origin")
        if _host_name(self.headers.get("Host") or "") not in LOOPBACK_NAMES or (
            origin is not None and (urlsplit(origin).hostname or "") not in LOOPBACK_NAMES
        ):
            self.close_connection = True
            self.send_error(403, "only loopback Host and Origin are accepted")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_CAPTURE:
            self.close_connection = True
            self.send_error(413 if length > 0 else 400, "bad or oversized request body")
            return
        body = self.rfile.read(length) if length else b""
        if not self.server.bases.get(name):
            self.send_error(502, f"no upstream for {name}: set its endpoint or --upstream")
            return
        started = time.monotonic()
        record: dict[str, Any] = {"upstream": name, "path": "/" + rest, "request": body}
        record["started"] = started
        record["host"] = urlsplit(self.server.bases[name]).hostname or ""
        gate, ticket = self.server.gate, None
        if gate is not None:  # 0.87: --budget (opentine._record_budget); 0.91: stop policy
            decision = self._admit(gate, name, rest, body)
            if not decision["ok"]:
                self._refuse(decision, record, started)
                return
            ticket = decision["ticket"]
        try:
            self._forward(self.server.bases[name], rest, body, record)
        except (OSError, http.client.HTTPException) as exc:
            record["error"] = f"{type(exc).__name__}: {exc}"
            payload = json.dumps(
                {"error": {"type": "upstream_unreachable", "message": record["error"]}}
            )
            if not record.get("sent"):
                self.send_response(502)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload.encode())
        finally:
            if gate is not None:
                gate.settle(ticket, record)
        record["duration"] = time.monotonic() - started
        self.server.capture(record)

    def _admit(self, gate: Any, name: str, rest: str, body: bytes) -> dict[str, Any]:
        from opentine._record_budget import role_of

        _, _, provider, dialect = UPSTREAMS[name]
        role = role_of(self.headers.get_all(ROLE_HEADER) or [])
        return gate.admit(provider, dialect, self.command, "/" + rest, body, role)

    def _refuse(self, decision: dict[str, Any], record: dict[str, Any], started: float) -> None:
        from opentine._record_budget import refusal

        payload = decision.get("body") or refusal(decision)  # 0.91: a stop names its own
        try:
            self.send_response(decision["status"])
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except OSError:  # 0.91: a halted child is gone before its refusal is written
            self.close_connection = True
        record.update(status=decision["status"], content_type="application/json",
                      response=payload, denied=decision["code"],
                      duration=time.monotonic() - started)  # fmt: skip
        self.server.capture(record)

    def _forward(self, base: str, rest: str, body: bytes, record: dict[str, Any]) -> None:
        target = urlsplit(base)
        path = target.path.rstrip("/") + "/" + rest
        kind = (
            http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
        )
        connection = kind(target.netloc, timeout=600)
        hop = _HOP if self.server.gate is None else _HOP | {ROLE_HEADER}
        headers = {k: v for k, v in self.headers.items() if k.lower() not in hop}
        headers["Accept-Encoding"] = "identity"  # so the recorder can read what it relays
        try:
            connection.request(self.command, path, body=body or None, headers=headers)
            response = connection.getresponse()
            record["status"] = response.status
            record["content_type"] = response.getheader("Content-Type", "")
            self.send_response(response.status)
            for key, item in response.getheaders():
                if key.lower() not in _HOP:
                    self.send_header(key, item)
            self.send_header("Connection", "close")
            self.end_headers()
            record["sent"] = True
            captured = bytearray()
            while chunk := response.read1(65536):
                self.wfile.write(chunk)
                self.wfile.flush()
                if len(captured) < MAX_CAPTURE:
                    captured += chunk[: MAX_CAPTURE - len(captured)]
            record["response"] = bytes(captured)
        finally:
            connection.close()

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _proxy


class RecordingServer(LingeringGuardedServer):
    max_clients = 64  # long-lived streams: a wider cap, still bounded

    def __init__(self, bases: dict[str, str], on_record: Callable[[dict[str, Any]], None],
                 gate: Any = None):  # fmt: skip
        super().__init__(("127.0.0.1", 0), _Handler)
        self.bases = bases
        self.gate = gate
        self._on_record = on_record
        self._lock = threading.Lock()

    def capture(self, record: dict[str, Any]) -> None:
        with self._lock:
            self._on_record(record)

    @property
    def port(self) -> int:
        return int(self.server_address[1])


def start(
    on_record: Callable[[dict[str, Any]], None],
    overrides: dict[str, str] | None = None,
    gate: Any = None,
) -> RecordingServer:
    server = RecordingServer(upstream_bases(dict(os.environ), overrides), on_record, gate)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
