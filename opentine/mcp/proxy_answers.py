"""What the HTTP relay of ``tine mcp-proxy`` records of an answer it passes on.

Clients differ in the ``Content-Type`` they read as JSON or as an event stream, so no list
of types decides what is recorded. An answer that names an event stream is split into its
events; any other body of a successful answer goes to the recorder as it is, which keeps a
JSON-RPC message and marks the run incomplete for anything else. An answer in an encoding
or a charset of its own, and one that sends the client to another server, leaves a note.

What no client reads as a message is not missed: text in a 202, which answers a notification,
and an event under a name of its own (``ping``) that holds no JSON-RPC message.
"""

from __future__ import annotations

import codecs
import http.client
import json
import re
from urllib.parse import urlsplit

from opentine.mcp.proxy_record import MAX_MESSAGE, SERVER, UNREADABLE, McpRecorder

_LINES = re.compile(rb"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+")
_NAME = re.compile(r"[\s\"']*([^\s\"',]*)")
_HIDDEN = re.compile(rb"(?:[\x0b\x0c\x1c-\x1e]|\xc2\x85|\xe2\x80[\xa8\xa9])data:")


def note(recorder: McpRecorder, why: str) -> None:
    """A step that says the client got something the run does not hold."""
    recorder.feed(SERVER, json.dumps({UNREADABLE: why}).encode())


def _charsets(kind: str) -> list[str]:
    """Every charset *kind* names, also where its parameters are written loosely."""
    named = []
    for part in kind.lower().split(";"):
        _, found, rest = part.partition("charset")
        while found:
            _, given, value = rest.partition("=")
            if not given:
                break
            name = _NAME.match(value)
            named.append(name[1] if name else "")
            _, found, rest = value[name.end() if name else 0 :].partition("charset")
    return named


def charset_problem(kinds: list[str]) -> str | None:
    """Why a body of these ``Content-Type`` values is refused: the server would read
    other text in it than the guards and the record do."""
    named = [name for kind in kinds for name in _charsets(kind)]
    if len(kinds) > 1 or any(name not in ("utf-8", "utf8") for name in named):
        return "the request body must be UTF-8 JSON, with one Content-Type"
    return None


def _may_hold_message(raw: bytes) -> bool:
    """Whether *raw* is, or in some charset or framing could be, a JSON-RPC message or batch."""
    if b"jsonrpc" in raw.replace(b"\0", b""):
        return True
    try:
        found = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return False
    except (ValueError, RecursionError):  # JSON that Python does not read, a client may
        return True
    items = found if isinstance(found, list) else [found]
    return any(isinstance(item, dict) and {"method", "id"} & set(item) for item in items)


class SseFeed:
    """Split an SSE stream into ``data:`` payloads, keeping at most MAX_MESSAGE bytes.

    As clients read it: a leading byte order mark is skipped and a line ends at CR, LF or CRLF.
    """

    def __init__(self, recorder: McpRecorder) -> None:
        self.recorder, self.line, self.data = recorder, bytearray(), bytearray()
        self.begun = self.after_cr = self.oversize = self.cut = False
        self.name = b""  # the event's name: clients read ``message``, or none, as a message

    def write(self, chunk: bytes) -> None:
        for piece in _LINES.findall(chunk):
            if piece == b"\n" and self.after_cr and not self.line:
                self.after_cr = False  # the second half of a CRLF
                continue
            text = piece.rstrip(b"\r\n")
            if len(self.line) + len(text) > MAX_MESSAGE:
                self.cut = True
            else:
                self.line += text
            self.after_cr = piece.endswith(b"\r")
            if len(text) < len(piece):
                self._end_line()

    def _end_line(self) -> None:
        line, cut = bytes(self.line), self.cut
        self.line.clear()
        self.cut = False
        if not self.begun:
            line, self.begun = line.removeprefix(codecs.BOM_UTF8), True
        if not line:
            self._end_event()
        elif line.startswith(b"data:"):
            self.oversize = self.oversize or cut or len(self.data) + len(line) > MAX_MESSAGE
            if not self.oversize:
                self.data += line[5:].removeprefix(b" ") + b"\n"
        elif line.startswith(b"event:"):
            self.name = line[6:].removeprefix(b" ")
        # Some clients end a line there, and read the data after it.
        if not line.startswith(b"data:") and _HIDDEN.search(line):
            note(self.recorder, "data after an unusual line end")

    def _end_event(self) -> None:
        if self.oversize or self.data.strip():
            raw = bytes(self.data)
            other = self.name not in (b"", b"message") and not self.oversize
            if other and not _may_hold_message(raw):
                texts = {"opentine_event": self.name, "data": raw}
                raw = json.dumps({k: v[:4096].decode("utf-8", "replace")
                                  for k, v in texts.items()}).encode()  # fmt: skip
            self.recorder.feed(SERVER, raw, self.oversize)
        self.data.clear()
        self.name = b""
        self.oversize = False

    def close(self) -> None:
        """The stream is over: what it left unfinished was sent to the client too."""
        self._end_line()
        self._end_event()


class Answer:
    """One answer as the client gets it, chunk by chunk."""

    def __init__(
        self, recorder: McpRecorder, method: str, response: http.client.HTTPResponse
    ) -> None:
        kind = (response.getheader("Content-Type") or "").lower()
        encoding = (response.getheader("Content-Encoding") or "identity").strip().lower()
        good = 200 <= response.status < 300
        stream, plain = kind.find("text/event-stream"), kind.find("application/json")
        self.recorder, self.kept, self.sse = recorder, bytearray(), None
        # What a DELETE or a failed request says in another type is no message to any client.
        self.reads = max(stream, plain) >= 0 or (good and method != "DELETE")
        self.accepted = response.status == 202
        self.why = None
        if encoding != "identity":
            self.why = f"Content-Encoding {encoding[:40]}"
        elif stream >= 0 and (plain < 0 or stream < plain):
            self.sse = SseFeed(recorder)
        if self.why is None and not self.accepted and charset_problem([kind]):
            self.why = f"Content-Type {kind[:80]}"
        if 300 <= response.status < 400 and urlsplit(response.getheader("Location") or "").netloc:
            note(recorder, "a redirect to a full address, which bypasses this relay")

    def write(self, chunk: bytes) -> None:
        if self.why is not None and self.reads:
            note(self.recorder, self.why)
            self.why = None
            self.reads = self.sse is not None
        if self.sse is not None:
            self.sse.write(chunk)
        elif self.reads and len(self.kept) <= MAX_MESSAGE:
            self.kept += chunk

    def close(self) -> None:
        if self.sse is not None:
            self.sse.close()
        elif self.kept.strip():
            oversize = len(self.kept) > MAX_MESSAGE
            if self.accepted and not oversize and not _may_hold_message(bytes(self.kept)):
                return
            self.recorder.feed(SERVER, bytes(self.kept[:MAX_MESSAGE]), oversize)


__all__ = ["Answer", "SseFeed", "charset_problem", "note"]
