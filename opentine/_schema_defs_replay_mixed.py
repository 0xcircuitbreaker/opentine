"""JSON Schemas for mixed replay (0.97).

``opentine-replay-mixed-1`` is the ``opentine.replay.mixed`` record a mixed run
carries in its metadata; ``opentine-replay-served-1`` is the
``opentine.replay.served`` claim in a served step's ``tool_info``. Both are claim
conventions on an ordinary run (docs/CONCEPTS.md), not object kinds.
``tine-cli-replay-mixed-1`` and ``tine-cli-replay-check-mixed-1`` are the
``tine replay --serve-recorded ... --json`` and ``--check-mixed --json`` outputs.
"""

from __future__ import annotations

from typing import Any

from opentine._schema_defs import BOOL, INT, STR, closed, doc, strs

_HEX = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
_FAULT = closed(
    ["call", "tool", "kind"],
    {
        "call": INT,
        "tool": STR,
        "kind": {"enum": ["timeout", "rate-limit", "partial", "schema-drift"]},
    },
)
_SPEC = closed(["kind", "tool", "p"], {"kind": STR, "tool": STR, "p": STR})
_CUT = closed(["serve", "live"], {"serve": strs(), "live": {"const": ["code"]}})
_INJECT = closed(
    ["specs", "seed", "commitment", "seed_source"],
    {
        "specs": {"type": "array", "items": _SPEC},
        "seed": INT,
        "commitment": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
        "seed_source": {"type": "object"},
    },
)

SCHEMAS: dict[str, dict[str, Any]] = {
    "opentine-replay-mixed-1": doc("opentine-replay-mixed-1", "opentine.replay.mixed record",
        "A mixed run's metadata record: the source run, the cut (served boundaries, live "
        "code), the live code's sha256, the fault seed and specs fixed before the run, and "
        "the faults and served count the run saw. A mixed run is a new run, never replay/v1.",
        closed(["convention", "source_run", "cut", "code_sha256", "inject", "faults", "served"],
               {"convention": {"const": "opentine.replay.mixed"}, "source_run": STR,
                "cut": _CUT, "code_sha256": _HEX, "inject": {"oneOf": [{"type": "null"}, _INJECT]},
                "faults": {"type": "array", "items": _FAULT}, "served": INT})),
    "opentine-replay-served-1": doc("opentine-replay-served-1", "opentine.replay.served claim",
        "On a served step's tool_info: the source run, the source step oid whose response was "
        "served, and the key of the normalised request both share.",
        closed(["source_run", "source_step", "request"],
               {"source_run": STR, "source_step": _HEX, "request": _HEX})),
    "tine-cli-replay-mixed-1": doc("tine-cli-replay-mixed-1", "tine replay --serve-recorded --json",
        "The new mixed run written: its id and path, the source run, the cut, how many steps "
        "were served from the recording and which faults were injected.",
        closed(["command", "schema", "run", "source", "status", "path", "cut", "served",
                "faults", "steps"], {
            "command": {"const": "replay-mixed"}, "schema": {"const": "tine-cli-replay-mixed/1"},
            "run": STR, "source": STR, "status": {"enum": ["completed", "failed"]}, "path": STR,
            "cut": _CUT, "served": INT, "faults": {"type": "array", "items": _FAULT},
            "steps": INT})),
    "tine-cli-replay-check-mixed-1": doc("tine-cli-replay-check-mixed-1",
        "tine replay --check-mixed --json",
        "A mixed run re-checked against its source: ok, and every problem found.",
        closed(["command", "schema", "run", "source", "ok", "problems"], {
            "command": {"const": "replay-check-mixed"},
            "schema": {"const": "tine-cli-replay-check-mixed/1"},
            "run": STR, "source": STR, "ok": BOOL, "problems": strs()})),
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {
    "replay-mixed": "tine-cli-replay-mixed-1",
    "replay-check-mixed": "tine-cli-replay-check-mixed-1",
}

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
