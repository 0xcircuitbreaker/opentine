"""JSON Schemas for the hub (0.99): ``tine hub ... --json``, the hub record claims, the index.

``opentine-hub-record-1`` is a claim convention on an existing attestation
(listing, report, delist), not an object kind; ``opentine-hub-index-1`` is a
derived document rebuilt from feeds (docs/HUB.md).
"""

from __future__ import annotations

from typing import Any

from opentine._schema_defs import FPR, INT, STR, closed, doc, strs

_DIGEST = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
_ATT = {"type": "string", "pattern": "^attestation:sha256:[0-9a-f]{64}$"}
_KIND = {"enum": ["run", "eval", "verdict"]}
_HEAD = {"schema": {"const": "tine-cli-hub/1"}, "ok": {"const": True}, "command": STR}
_ENTRY = closed(["listing", "kind", "item", "digest", "title", "tags", "publisher", "listed_at",
                 "reports"], {"listing": _DIGEST, "kind": _KIND, "item": STR, "digest": _DIGEST,
                              "title": STR, "tags": strs(), "publisher": FPR, "listed_at": STR,
                              "reports": INT})  # fmt: skip
_RECORD = {"oneOf": [
    closed(["convention", "kind", "item", "digest", "title", "tags", "visibility"], {
        "convention": {"const": "opentine.hub.listing"}, "kind": _KIND, "item": STR,
        "digest": _DIGEST, "title": STR, "tags": strs(), "visibility": {"const": "public"}}),
    closed(["convention", "listing", "reason"], {
        "convention": {"enum": ["opentine.hub.report", "opentine.hub.delist"]},
        "listing": _DIGEST, "reason": STR}),
]}  # fmt: skip
_SHAPES = [
    closed(["command", "schema", "ok", "oid", "digest", "signer"], {
        **_HEAD, "oid": _ATT, "digest": _DIGEST, "signer": FPR, "item": STR, "kind": _KIND,
        "listing": _DIGEST}),
    closed(["command", "schema", "ok", "records"], {**_HEAD, "records": INT, "output": STR}),
    closed(["command", "schema", "ok", "entries", "delisted", "unreadable_feeds"], {
        **_HEAD, "entries": INT, "delisted": INT, "unreadable_feeds": INT, "output": STR}),
    closed(["command", "schema", "ok", "entries"], {
        **_HEAD, "entries": {"type": "array", "items": _ENTRY}}),
]  # fmt: skip

SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-hub-1": doc("tine-cli-hub-1", "tine hub list|report|delist|records|index|search "
        "--json", "`list`, `report` and `delist` sign and hold one hub record; `records` writes "
        "this repository's hub records as a feed file; `index` builds the hub index from feeds "
        "under this repository's pinned trust; `search` reads an index.",
        {"anyOf": _SHAPES}),
    "opentine-hub-record-1": doc("opentine-hub-record-1", "opentine.hub.* claims",
        "A hub listing, report or delisting. A claim convention on an existing attestation, "
        "not an object kind.", _RECORD),
    "opentine-hub-index-1": doc("opentine-hub-index-1", "opentine.hub.index document",
        "The hub index: the trusted, not delisted listings found in the feeds, in canonical "
        "JSON, rebuilt byte-identically from the same records.", closed(
            ["index", "entries", "delisted"], {"index": {"const": "opentine.hub.index"},
                                               "entries": {"type": "array", "items": _ENTRY},
                                               "delisted": {"type": "array",
                                                            "items": _DIGEST}})),
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {
    f"hub {v}": "tine-cli-hub-1" for v in ("list", "report", "delist", "records", "index", "search")
}

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
