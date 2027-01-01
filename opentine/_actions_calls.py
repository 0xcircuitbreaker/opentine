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
    if text.startswith("*** ") or tool_key(name) == "apply_patch":
        return {"patch": value}
    return {"command": value} if "exec" in verbs(name, None, []) else None


class Calls:
    """The tool calls of one run, met in step order."""

    def __init__(self) -> None:
        self._open: dict[str, dict[str, Any] | None] = {}  # call id -> call; None once used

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
                self._open[call["id"]] = call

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
