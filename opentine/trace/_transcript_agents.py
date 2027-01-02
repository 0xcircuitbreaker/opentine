"""Claude Code subagent transcripts: ``<session>/subagents/**/agent-*.jsonl``.

Current Claude Code no longer writes subagent work into the session file as
``isSidechain`` lines; each subagent gets its own transcript in a ``subagents``
folder beside the session. Importing only the session file dropped every
subagent model call -- most of a session's calls and cost, with no warning
(final security pass 2, #3). Each subagent file is read with the same bounds as
the session, its events keep their own span ids (prefixed with the agent id) and
its first event hangs under the tool step whose result named that agent. The
agents of a workflow run sit deeper, in ``subagents/workflows/<run id>/``; each
hangs under the tool step that started the run.

Bounded: at most :data:`MAX_AGENT_FILES` files, in real folders at most
:data:`MAX_DEPTH` deep, real files only (no symlinks),
each file on disk read once (a hard link or second path to the same inode, or to
the session itself, is skipped), each at most as large as a session may be, a byte
budget for all of them charged before a file is parsed -- whether its import then
succeeds or not -- and the transcript event cap across the whole session. Whatever
is left out is counted in a warning on the first event, never silently dropped.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from opentine.trace._import_helpers import note_import_warning
from opentine.trace._import_notes import note_left_out
from opentine.trace._transcript_common import (
    MAX_EVENTS,
    MAX_SOURCE_BYTES,
    SHAPE_ERRORS,
    bounded_id,
    event,
    records,
)
from opentine.trace.schema import TraceEvent

MAX_AGENT_FILES = 1_000
#: How deep below ``subagents`` a transcript may sit, and how many entries one
#: session's folders may hold before the search stops.
MAX_DEPTH = 6
MAX_ENTRIES = 50_000
#: All of a session's agent files together. They are read line by line, one at a time.
MAX_AGENT_BYTES = 2 * 1024 * 1024 * 1024


def build(source: Any, builder: Any, *, total_limit: int = MAX_SOURCE_BYTES) -> int:
    """Feed every record of *source* to *builder*; how many were skipped."""
    skipped = 0
    for record in records(source, total_limit=total_limit):
        try:
            builder.feed(record)
        except SHAPE_ERRORS:
            skipped += 1
            builder.pending, builder.held = [], []
    try:
        builder.flush()
    except SHAPE_ERRORS:
        skipped += 1
    return skipped


def agent_files(session: Path) -> list[Path]:
    """The subagent transcripts beside *session*, sorted; regular files only."""
    return find_agents(session)[0]


def find_agents(session: Path) -> tuple[list[Path], int]:
    """``(transcripts, unread)``: the files to read, and how many were found and are not."""
    found: list[Path] = []
    unread = entries = 0
    folders = [(session.with_suffix("") / "subagents", 0)]
    while folders:
        folder, depth = folders.pop()
        if _linked(folder) or not folder.is_dir():
            unread += depth == 0 and _linked(folder)
            continue
        try:
            with os.scandir(folder) as listing:
                names = sorted(item.name for item in listing)
        except OSError:
            unread += 1
            continue
        for name in names:
            entries += 1
            path = folder / name
            if entries > MAX_ENTRIES:
                return sorted(found), unread + 1
            if name.startswith("agent-") and name.endswith(".jsonl"):
                if _linked(path) or not path.is_file():
                    unread += 1
                else:
                    found.append(path)
            elif _linked(path):
                unread += path.is_dir()
            elif path.is_dir():
                if depth + 1 > MAX_DEPTH:
                    unread += 1
                else:
                    folders.append((path, depth + 1))
    return sorted(found), unread


def _linked(path: Path) -> bool:
    """A symlink, or (on Windows) a junction: never followed."""
    junction = getattr(path, "is_junction", None)  # Python 3.12
    return path.is_symlink() or bool(junction and junction())


def with_subagents(
    session: Path,
    events: list[TraceEvent],
    links: dict[str, str],
    make_builder: Callable[..., Any],
) -> list[TraceEvent]:
    """*events* followed by every subagent's events, each linked to its spawner."""
    files, unread = find_agents(session)
    trace_id = events[0].trace_id
    budget = MAX_AGENT_BYTES
    combined = list(events)
    left_out = unread + max(0, len(files) - MAX_AGENT_FILES)
    seen = {_identity(session)}
    names: set[str] = set()
    duplicates = 0
    for path in files[:MAX_AGENT_FILES]:
        identity = _identity(path)
        if identity is None or identity in seen:
            duplicates += identity is not None
            left_out += identity is None
            continue
        seen.add(identity)
        size = _size(path)
        agent = bounded_id(path.stem.removeprefix("agent-"), "agentId")
        run = bounded_id(path.parent.name, "runId")
        name = f"{run}:{agent}" if agent in names else agent  # one id in two workflow runs
        names.add(name)
        edge = _edge(trace_id, agent, name, links.get(agent) or links.get(run), combined)
        builder = make_builder(trace_id, f"agent-{name}/", edge.span_id)
        if size > min(budget, MAX_SOURCE_BYTES):
            left_out += 1
            continue
        budget -= size  # charged up front: a file that then fails still cost a read
        try:
            build(path, builder, total_limit=max(size, 0))
        except (OSError, ValueError):
            left_out += 1
            continue
        found = builder.chain.events if builder.chain else []
        for nested, span in builder.agents.items():  # a subagent's own subagents (0.13)
            links.setdefault(nested, span)
        if len(combined) + len(found) + 1 > MAX_EVENTS:
            left_out += 1
            continue
        if found:  # the typed edge first, then the subagent's own events under it
            combined.append(edge)
            combined.extend(found)
    if duplicates:
        first = combined[0]
        attributes = dict(first.attributes or {})
        note_import_warning(
            attributes, f"{duplicates} duplicate subagent transcript(s) skipped (same file)"
        )
        combined[0] = replace(first, attributes=attributes)
    if left_out:
        first = combined[0]
        attributes = dict(first.attributes or {})
        # at least one call each
        note_left_out(attributes, left_out, f"{left_out} subagent transcript(s) not imported")
        combined[0] = replace(first, attributes=attributes)
    return combined


def _edge(
    trace_id: str, agent: str, name: str, spawner: str | None, events: list[TraceEvent]
) -> TraceEvent:
    """A typed ``subagent`` event: the delegating tool call -> the subagent's steps.

    Without it a subagent's first event hung directly under the tool call, and
    nothing in the run said "a separate agent did this" -- the edge carries the
    agent id, so the delegation survives import, storage and export as a link.
    """
    when = next((item.timestamp for item in events if item.span_id == spawner), 0.0)
    return event(
        "subagent",
        when,
        trace_id,
        f"agent-{name}/spawn",
        parent=spawner,
        actor=agent,
        inputs={"agent_id": agent},
        attributes={"source": "claude-code-transcript", "claude_code.subagent": True},
    )


def _identity(path: Path) -> tuple[Any, ...] | None:
    """One key per file on disk (device, inode): hard links share it."""
    try:
        stat = path.stat()
        return (stat.st_dev, stat.st_ino)
    except OSError:
        return None


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


__all__ = ["MAX_AGENT_FILES", "agent_files", "build", "find_agents", "with_subagents"]
