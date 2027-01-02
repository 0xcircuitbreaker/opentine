"""Recording imported events as a run, with the importer's agent identity.

Split from :mod:`opentine.commands.import_cmd`. A transcript import names the agent CLI
that wrote it, so its run gets an ``opentine-agent/1`` record (harness from the
format, the first model seen, a fresh instance nonce) instead of reading as a
``legacy:`` label. Like every identity record it is a claim: the agent wrote
the transcript.
"""

from __future__ import annotations

import secrets
from typing import Any

from opentine import _agent_identity as identity
from opentine._file_originals import KEY, hoist_events
from opentine._import_known import importing, known_import
from opentine._import_target import ImportTarget, as_target
from opentine.repository._annotations import (
    annotation_ref,
    load_run_annotation,
    write_run_annotation,
)
from opentine.repository._write_batch import batched
from opentine.trace._import_notes import LEFT_OUT, lift_left_out
from opentine.trace.recorder import Recorder
from opentine.trace.schema import TraceEvent

#: Which agent CLI each transcript format comes from.
HARNESS_OF = {
    "claude-code-transcript": "claude-code",
    "codex-session": "codex",
    "gemini-session": "gemini",
    "qwen-session": "qwen",
    "pi-session": "pi",
    "opencode-session": "opencode",
    "atif": "atif",
    "hermes-trajectory": "hermes",
    "entire": "entire",
    "cline-task": "cline",
    "roo-task": "roo-code",
}


def first_model(events: list[TraceEvent]) -> str:
    return next((item.model for item in events if item.kind == "model" and item.model), "")


def import_identity(
    source_format: str, events: list[TraceEvent], *, harness: str = "", **lineage: str
) -> dict[str, Any] | None:
    """The record for an imported run, or ``None`` for a non-transcript format."""
    name = harness or HARNESS_OF.get(source_format, "")
    if not name and source_format.startswith("adapter:"):
        from opentine.harnesses._adapter_spec import resolve

        name = resolve(source_format[8:]).harness or source_format[8:]
    if not name:
        return None
    try:
        return identity.build(
            harness=name, model=first_model(events), instance=secrets.token_hex(16), **lineage
        )
    except identity.IdentityError:
        try:  # a malformed lineage claim is dropped, never guessed
            return identity.build(harness=name, model=first_model(events))
        except identity.IdentityError:
            return None


def annotate(repo: Any, run_id: str, metadata: dict[str, Any]) -> None:
    kept = {key: value for key, value in metadata.items() if value}
    if kept:
        write_run_annotation(repo, run_id, kept, [])


def _renote(repo: Any, run_id: str, note: dict[str, Any] | None) -> None:
    """Bring a stored import's left-out *note* up to date: its events alone did not change."""
    metadata, tags = load_run_annotation(repo, run_id)
    if metadata.get(LEFT_OUT) != note:
        kept = {key: value for key, value in metadata.items() if key != LEFT_OUT}
        write_run_annotation(repo, run_id, {**kept, LEFT_OUT: note} if note else kept, tags)


class _Known(Exception):
    """The session is stored already, as the run in ``args[0]``."""


def record(
    repo: Any,
    events: list[TraceEvent],
    ref: str | None | ImportTarget,
    capture: dict | None,
    source_format: str = "",
) -> str:
    """Record *events* on *ref* and annotate the run; its final id.

    A session already stored keeps the run it has (:mod:`opentine._import_known`), and
    nothing of this import is written: the batch is dropped with the exception.
    """
    target = as_target(ref)
    events, left_out = lift_left_out(events)
    events, originals = hoist_events(events)  # file originals: run metadata, not steps
    target.check()  # before any object is written
    # Built off-ref, then published in one rebasing CAS: parallel importers on
    # one ref all succeed and the reflog never shows a half-imported run (SEC-1).
    try:
        with batched(repo):
            recorder = Recorder.start(repo, ref=None, capture=False)
            recorder.import_events(events, trusted_billing=True)  # distrusted, priced by the caller
            run_id = recorder.finalize()
            with importing(repo):
                if known := known_import(repo, run_id):
                    raise _Known(known)
                target.publish(repo, run_id)
    except _Known as found:
        run_id, target.reused = found.args[0], True
        target.publish(repo, run_id)
        if repo.read_ref(annotation_ref(run_id)):
            _renote(repo, run_id, left_out)
            return run_id
    # A transcript is the agent's own, agent-writable account of itself.
    annotate(
        repo,
        run_id,
        {
            "capture": capture,
            "agent_identity": import_identity(source_format, events) if capture else None,
            KEY: originals,
            LEFT_OUT: left_out,
        },
    )
    return run_id


__all__ = ["HARNESS_OF", "annotate", "first_model", "import_identity", "record"]
