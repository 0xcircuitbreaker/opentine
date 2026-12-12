"""``tine hub verdicts|delist-verdict|export --json`` (CLI layout batch 2, 0.99.10).

The canonical spelling of ``tine feed hub|report|export``. The schema is keyed by
the argv typed: the old spelling still prints ``tine-cli-feed-hub/1`` byte for
byte; the hub spelling prints these shapes, the same fields under the hub
command names, and ``verdicts`` also reports each listed feed whose cached
verdicts a recheck no longer confirms (``refused``).
"""

from __future__ import annotations

import copy
from typing import Any

from opentine.schemas.defs import STR, closed, doc
from opentine.schemas.defs_feed import _EXPORT, _HUB, _REPORT


def _renamed(shape: dict[str, Any], command: str, **extra: Any) -> dict[str, Any]:
    out = copy.deepcopy(shape)
    out["properties"]["command"] = {"const": command}
    out["properties"]["schema"] = {"const": "tine-cli-hub-verdicts/1"}
    for name, prop in extra.items():
        out["properties"][name] = prop
        out["required"].append(name)
    return out


_REFUSED = {"type": "array", "items": closed(["origin", "code"], {
    "origin": STR, "code": {"type": "string", "pattern": "^hub\\.[a-z-]+$"}})}  # fmt: skip

SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-hub-verdicts-1": doc("tine-cli-hub-verdicts-1",
        "tine hub verdicts|delist-verdict|export --json",
        "The hub index of listed feeds' federated verdicts (with the listed feeds a recheck "
        "refuses), a delisting of one verdict from this node's index, and the HF "
        ".eval_results / EEE export rows (field names assumed), each linking to its feed "
        "entry. `tine feed hub|report|export` (deprecated aliases) print tine-cli-feed-hub/1.",
        {"oneOf": [_renamed(_HUB, "hub verdicts", refused=_REFUSED),
                   _renamed(_REPORT, "hub delist-verdict"),
                   _renamed(_EXPORT, "hub export")]}),
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {
    f"hub {v}": "tine-cli-hub-verdicts-1" for v in ("verdicts", "delist-verdict", "export")
}

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
