"""Content fingerprints of a training or eval dataset (0.92).

A dataset is a JSON Lines file of objects. Its **digest** is the eval dataset
digest (:func:`opentine._eval_dataset.dataset_digest`), so an eval verdict's
``dataset`` and a derivation record name the same thing. Each item also has
**fingerprints** of two kinds that do not change when the data is re-encoded or re-routed:

``c``  SHA-256 of the canonical JSON of the item without ``id`` and ``metadata``
       (key order, whitespace, escapes and renumbered ids do not change it);
``t``  SHA-256 of each text leaf of the item -- every string and number,
       NFKC-normalised, case-folded, with runs of whitespace collapsed -- that
       is at least :data:`MIN_TEXT` characters long (renamed or re-nested
       fields, a chat template wrapped around the same text do not change it).

Fingerprints are kept as their first 32 hex digits (128 bits). Matching is
conservative: two datasets that share one long text leaf share an item, and a
mark only ever refuses.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from pathlib import Path
from typing import Any

from opentine.kernel import canonical_json

MAX_ITEMS = 1_000_000
MIN_TEXT = 12
_SPACE = re.compile(r"\s+")
_SKIP = ("id", "metadata")


class FingerprintError(ValueError):
    """A dataset file that cannot be read as JSON Lines of objects."""


def read_items(path: Path) -> list[dict[str, Any]]:
    """The objects of a JSON Lines file (untrusted: nesting-limited, bytes I/O)."""
    from opentine import _json_shallow

    raw = Path(path).read_bytes()
    items: list[dict[str, Any]] = []
    for number, line in enumerate(raw.split(b"\n"), 1):
        if not line.strip():
            continue
        try:
            item = _json_shallow.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise FingerprintError(f"{path}: line {number} is not JSON: {exc}") from None
        if not isinstance(item, dict):
            raise FingerprintError(f"{path}: line {number} is not an object")
        items.append(item)
        if len(items) > MAX_ITEMS:
            raise FingerprintError(f"{path}: more than {MAX_ITEMS} items")
    return items


def _leaves(value: Any, out: list[str]) -> None:
    if isinstance(value, dict):
        for key in sorted(value):
            _leaves(value[key], out)
    elif isinstance(value, list):
        for entry in value:
            _leaves(entry, out)
    elif isinstance(value, bool):
        return
    elif isinstance(value, (int, float, str)):
        text = _SPACE.sub(" ", unicodedata.normalize("NFKC", str(value)).casefold()).strip()
        if len(text) >= MIN_TEXT:
            out.append(text)


def item_fingerprints(item: dict[str, Any]) -> list[str]:
    """``["c:HEX32", "t:HEX32", ...]``: one ``t`` per long text leaf."""
    body = {k: v for k, v in item.items() if k not in _SKIP}
    out = ["c:" + hashlib.sha256(canonical_json(body)).hexdigest()[:32]]
    leaves: list[str] = []
    _leaves(body, leaves)
    out += sorted({"t:" + hashlib.sha256(t.encode("utf-8")).hexdigest()[:32] for t in leaves})
    return out


def describe(items: list[dict[str, Any]]) -> dict[str, Any]:
    """``{"digest", "count", "fingerprints"}`` of a dataset's items (fingerprints sorted)."""
    from opentine._eval_dataset import dataset_digest

    prints = sorted({fp for item in items for fp in item_fingerprints(item)})
    return {"digest": dataset_digest(items), "count": len(items), "fingerprints": prints}


def describe_file(path: Path) -> dict[str, Any]:
    return describe(read_items(path))


__all__ = ["FingerprintError", "MAX_ITEMS", "MIN_TEXT", "describe", "describe_file",
           "item_fingerprints", "read_items"]  # fmt: skip
