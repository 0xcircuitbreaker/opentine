"""The ``outputSchema`` and annotations of every MCP tool.

A tool generated from a command publishes that command's ``--json`` schema
(``docs/schemas``), narrowed to the one shape the tool returns and with its
references inlined: a client must not have to fetch anything to read it. The
root is always ``"type": "object"``, which MCP 2025-11-25 requires. A tool that
returns text or a list keeps the ``{"result": ...}`` schema the SDK derives.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from typing import Any

from opentine.mcp.registry import TOOLS

_S, _I, _N, _B = ({"type": t} for t in ("string", "integer", "number", "boolean"))
_O: dict[str, Any] = {"type": "object"}
_L = {"type": "array", "items": _O}


def _open(required: str = "", **properties: Any) -> dict[str, Any]:
    out = {"type": "object", "properties": properties}
    return {**out, "required": required.split()} if required else out


def _null(schema: dict[str, Any]) -> dict[str, Any]:
    return {"anyOf": [schema, {"type": "null"}]}


#: Tools whose command has no published schema, and the hand-written ones.
_OWN: dict[str, dict[str, Any]] = {
    "log": _open("command repo ref entries count", command=_S, repo=_S, ref=_S, entries=_L,
                 count=_I),
    "fleet_status": _open("command fleets", command=_S, fleets=_L),
    "fanout_status": _open("command fanouts", command=_S, fanouts=_L),
    "agent_show": _open("command", command=_S, run_id=_S, agent_ref=_null(_S), identity=_null(_O),
                        trust=_S, reason=_S, lineage_verified=_B, runs=_L),
    "stats": _open("command scope totals groups unreadable", command=_S, scope=_S, totals=_O,
                   groups=_L, unreadable=_I),
    "eval_verify": _open("command ok eval items passed failed mean_score failures", command=_S,
                         ok=_B, eval=_null(_S), items=_I, passed=_I, failed=_I, mean_score=_S,
                         failures=_L),
    "find_actions": _open("matched coverage", matched=_I, coverage=_O, actions=_L, groups=_L),
    "recall": _open("indexed query results memories", indexed=_B, query=_S, results=_L,
                    memories=_L, hint=_S),
    "inspect_object": _O,
    "semantic_diff": _O,
    "fork_run": _open("new_run_id forked_from fork_point path", new_run_id=_S, forked_from=_S,
                      fork_point=_S, path=_S),
    "fork_run_v3": _open("ref run_id", ref=_S, run_id=_S),
    "resume_run_v3": _open("ref run_id", ref=_S, run_id=_S),
    "evaluate_run": _open("attestation_id", attestation_id=_S),
    "attest_run": _open("attestation_id", attestation_id=_S),
}  # fmt: skip


def _inline(node: Any) -> Any:
    from opentine import schemas

    if isinstance(node, list):
        items = []
        for item in node:
            items.append(_inline(item))
        return items
    if not isinstance(node, dict):
        return node
    if isinstance(ref := node.get("$ref"), str):
        return _inline(_bare(schemas.get(ref)))
    members = {}
    for key, value in node.items():
        members[key] = _inline(value)
    return members


def _bare(schema: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in schema.items() if k not in ("$schema", "$id", "title", "description")}


def _answers(shape: dict[str, Any], command: str) -> bool:
    named = shape.get("properties", {}).get("command", {})
    return named.get("const") == command or command in named.get("enum", ())


def output_schema(name: str) -> dict[str, Any] | None:
    """The schema tool *name* publishes; ``None`` where the SDK derives it."""
    if name in _OWN:
        return _OWN[name]
    spec = TOOLS.get(name)
    if spec is None or not spec.argv:
        return None
    from opentine import schemas

    command = " ".join(spec.argv)
    schema = _inline(_bare(schemas.get(spec.schema or schemas.COMMAND_SCHEMAS[command])))
    if shapes := [s for s in schema.get("anyOf", ()) if _answers(s, command)]:
        rest = {k: v for k, v in schema.items() if k != "anyOf"}
        schema = {**rest, **shapes[0]} if len(shapes) == 1 else {**rest, "anyOf": shapes}
    return {**schema, "type": "object"}


def typed(function: Callable[..., Any], name: str) -> Callable[..., Any]:
    """*function* with a return annotation that publishes :func:`output_schema`."""
    schema = output_schema(name)
    if schema is None:
        return function
    import functools

    from pydantic import RootModel

    class Output(RootModel[dict[str, Any]]):
        @classmethod
        def __get_pydantic_json_schema__(cls, _core: Any, _handler: Any) -> dict[str, Any]:
            return schema

    @functools.wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        return function(*args, **kwargs)

    signature = inspect.signature(function, eval_str=True)
    wrapper.__signature__ = signature.replace(return_annotation=Output)  # type: ignore[attr-defined]
    return wrapper


def annotations(name: str) -> Any:
    """Hints a client may use to decide what to ask about: read or write, never destructive."""
    from mcp.types import ToolAnnotations

    writes = TOOLS[name].writes
    return ToolAnnotations.model_validate(
        {"readOnlyHint": not writes, "destructiveHint": False, "openWorldHint": False}
    )


__all__ = ["annotations", "output_schema", "typed"]
