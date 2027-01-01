"""The name and arguments of a recorded tool call, wherever its capture put them.

A tool step normally carries ``inputs.name`` and ``inputs.arguments``. Some
captures keep them elsewhere: Claude Code, Qwen Code, Pi and Cline transcripts
record a call's arguments once, on the model step that made it (``outputs.tool_calls``),
and the tool step names the call by id; older per-turn captures name the tool only
as the event's actor. :class:`Calls` walks a run's steps in order and gives each
tool step its own inputs completed from there, so nothing is stored twice and runs
recorded earlier read the same as new ones.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from opentine import _json_shallow
from opentine._actions_parse import tool_key, verbs
from opentine._graph_types import StepKind

_CALL_ID_KEYS = ("tool_use_id", "call_id", "tool_call_id")
_ARGUMENT_KEYS = ("arguments", "input", "args")


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _given(mapping: dict[str, Any], keys: tuple[str, ...]) -> Any:
    return next((mapping[key] for key in keys if mapping.get(key) is not None), None)


def as_arguments(value: Any, name: str = "") -> dict[str, Any] | None:
    """*value* as an arguments mapping, or ``None`` when it cannot be read as one.

    Codex writes a call's arguments as a JSON object in a string, and a patch or a
    shell line as plain text.
    """
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return {}
    if text.startswith("{"):
        try:
            parsed = _json_shallow.loads(text)
        except (ValueError, RecursionError):
            return None
        return parsed if isinstance(parsed, dict) else None
    if tool_key(name) == "apply_patch":
        return {"patch": value}
    if tool_key(name) == "exec_command" or "exec" in verbs(name, None, []):
        # Run by a shell, whatever it looks like (Codex's exec_command has no verb of its
        # own: a signed action manifest holds the verbs, so their table stays as it is).
        return {"command": value}
    return {"patch": value} if text.startswith("*** Begin Patch") else None


def _same(name: Any, arguments: Any) -> str:
    """What a call and a step that names no call id have in common."""
    return json.dumps([name, arguments], sort_keys=True, default=str)


class Calls:
    """The tool calls of one run, met in step order."""

    def __init__(self) -> None:
        self._open: dict[str, dict[str, Any] | None] = {}  # call id -> call; None once used
        self._waiting: dict[str, dict[str, Any]] = {}  # call id -> call with no result yet
        self._replaced = 0  # calls whose id another call took before they had a result
        self._loose: list[dict[str, Any]] = []  # inputs of tool steps that name no call

    def read(self, step: Any) -> dict[str, Any] | None:
        """The next step of the run: a tool step's completed inputs, else ``None``."""
        if step.kind == StepKind.tool:
            return self.inputs(step)
        self.meet(step)
        return None

    def meet(self, step: Any) -> None:
        """Remember the calls a model step made."""
        listed = _dict(step.outputs).get("tool_calls")
        for call in listed if isinstance(listed, list) else []:
            if isinstance(call, dict) and isinstance(call.get("id"), str) and call["id"]:
                self._replaced += self._waiting.get(call["id"], call) != call
                self._open[call["id"]] = self._waiting[call["id"]] = call

    def unanswered(self) -> int:
        """How many calls met so far have no tool step: what became of them is not known.

        A step that names no call id answers a call with its name and arguments.
        """
        loose = Counter(
            _same(inputs.get("name"), _given(inputs, _ARGUMENT_KEYS)) for inputs in self._loose
        )
        left = self._replaced
        for call in self._waiting.values():
            function = _dict(call.get("function"))
            given = _given(call, _ARGUMENT_KEYS)
            given = _given(function, _ARGUMENT_KEYS) if given is None else given
            key = _same(call.get("name") or function.get("name"), given)
            left += not loose[key]
            loose[key] -= bool(loose[key])
        return left

    def inputs(self, step: Any) -> dict[str, Any]:
        """A tool step's inputs with its name and arguments filled in; no ``arguments``
        when none were recorded.

        Only the first result of a call gets the call's arguments: a second one is
        the same call, and copying them each time would multiply a large argument.
        """
        inputs = dict(_dict(step.inputs))
        call_id = _given(inputs, _CALL_ID_KEYS)
        known = isinstance(call_id, str) and call_id in self._open
        call = _dict(self._open.get(call_id)) if known else {}
        if known:
            self._waiting.pop(call_id, None)
        elif not call_id:
            self._loose.append(inputs)
        function = _dict(call.get("function"))
        if not inputs.get("name"):
            actor = step.actor if step.actor != "tool" else ""  # "tool": no name was known
            named = (_dict(step.tool_info).get("name"), call.get("name"), function.get("name"))
            if name := next((name for name in (*named, actor) if name), None):
                inputs["name"] = name
        if _given(inputs, ("arguments", "input")) is not None:
            return inputs
        inputs.pop("arguments", None)
        if known:
            self._open[call_id] = None
            found = _given(call, _ARGUMENT_KEYS) if call else {}
            inputs["arguments"] = _given(function, _ARGUMENT_KEYS) if found is None else found
        return inputs


__all__ = ["Calls", "as_arguments"]
