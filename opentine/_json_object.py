"""Load JSON that must be an object, typed as one."""

from __future__ import annotations

from typing import Any

from opentine import _json_shallow


def load_object(raw: str | bytes, what: str) -> dict[str, Any]:
    """The JSON object in *raw*; :class:`ValueError` naming *what* for any other value."""
    value = _json_shallow.loads_file(raw)
    if not isinstance(value, dict):
        raise ValueError(f"{what} is not a JSON object")
    return value
