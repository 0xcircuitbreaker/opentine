"""Which session a CLI's session-end hook means (``tine import --session-from-stdin``).

An agent CLI starts the hook with one JSON event on stdin that names the session
which ended. The newest log on disk may belong to another session that is still
running, so the event decides:

1. ``transcript_path``, when it is a file inside that CLI's own session folder;
2. ``session_id``, matched against the names of the logs in that folder;
3. the newest log, only when the event names no session at all.

The event is untrusted input: it is read up to a size limit, and a log outside
the session folder (also through a linked file or folder) is never imported.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import IO, Any

from opentine import _json_shallow
from opentine.commands.errors import fail, note
from opentine.commands.import_sessions import Session, _locations, sessions

MAX_EVENT_BYTES = 1024 * 1024
_MAX_ID = 128
_HELP = "With --from-default-location: import the session named by the hook event on stdin"


def add_event_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--session-from-stdin", action="store_true", help=_HELP)


def read_event(stream: IO[bytes] | None = None) -> dict[str, Any]:
    """The hook event on stdin; ``{}`` for a terminal, no input, or no JSON object."""
    if stream is None:
        if sys.stdin is None or sys.stdin.closed or sys.stdin.isatty():
            return {}  # run by hand: never wait for somebody to type an event
        stream = sys.stdin.buffer
    try:
        data = stream.read(MAX_EVENT_BYTES + 1)
    except (OSError, ValueError):
        return {}
    if len(data) > MAX_EVENT_BYTES:
        raise ValueError(f"the hook event on stdin is over {MAX_EVENT_BYTES} bytes")
    try:
        event = _json_shallow.loads_file(data) if data.strip() else {}
    except (ValueError, RecursionError):
        raise ValueError("the hook event on stdin is not valid JSON") from None
    return event if isinstance(event, dict) else {}


def _inside(path: Path, roots: list[Path]) -> bool:
    return any(path != root and path.is_relative_to(root) for root in roots)


def _transcript(value: Any, source_format: str) -> tuple[Path | None, bool]:
    """The log a ``transcript_path`` names, and whether it names a place in the folder."""
    if not isinstance(value, str) or not value or "\0" in value:
        return None, False
    given = Path(os.path.abspath(os.path.expanduser(value)))
    for name, root, _pattern in _locations():
        if source_format not in ("auto", name):
            continue
        # Compared as text first: a path elsewhere (a network share) is not even looked at.
        if not _inside(given, [Path(os.path.abspath(root)), root.resolve()]):
            continue
        try:
            real = given.resolve(strict=True)
        except (OSError, RuntimeError):
            return None, True
        if _inside(real, [root.resolve()]) and real.is_file():
            return real, True
    return None, False


def _logs(source_format: str) -> list[Session]:
    """:func:`sessions` without a log that a linked folder puts outside the session folder."""
    roots: dict[str, list[Path]] = {}
    for name, root, _pattern in _locations():
        roots.setdefault(name, []).append(root.resolve())
    return [
        item
        for item in sessions(source_format)  # OpenCode's are rows of its one database
        if item.source_format not in roots
        or _inside(item.path.resolve(), roots[item.source_format])
    ]


def _by_id(session: str, source_format: str) -> Path | None:
    """The newest log whose name carries *session* whole (Gemini CLI: its first 8 characters)."""
    for item in _logs(source_format):
        stem = item.path.name.split(".", 1)[0]
        wanted = session[:8] if item.source_format == "gemini-session" else session
        if stem == wanted or stem.endswith(f"-{wanted}"):
            return item.path
    return None


def ended_session(source_format: str, event: dict[str, Any]) -> str | None:
    """The log to import for *event*; ``None`` when its session never wrote one."""
    path, ours = _transcript(event.get("transcript_path"), source_format)
    if path is not None:
        return str(path)
    value = event.get("session_id")
    session = value if isinstance(value, str) else ""
    named = any(event.get(key) not in (None, "") for key in ("session_id", "transcript_path"))
    if 8 <= len(session) <= _MAX_ID and (found := _by_id(session, source_format)):
        return str(found)
    if ours:
        return None
    if named:
        raise ValueError("the session the hook event names has no log in the default location")
    if not (logs := _logs(source_format)):
        raise ValueError("no agent session logs found in the default locations")
    return str(logs[0].path)


def choose_source(args: argparse.Namespace) -> bool:
    """Point ``args.source`` at the session to import; ``False`` when there is nothing to."""
    if not args.session_from_stdin:
        return True
    if not args.from_default_location:
        fail("--session-from-stdin needs --from-default-location.")
    try:
        args.source = ended_session(args.format, read_event())
    except ValueError as exc:
        fail(f"Import failed: {exc}", cause=exc)
    if args.source is None:
        note("The session that ended wrote no log; nothing to import.")
    return args.source is not None


__all__ = ["MAX_EVENT_BYTES", "add_event_arg", "choose_source", "ended_session", "read_event"]
