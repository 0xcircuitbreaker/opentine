"""A public copy's JSON stays JSON: checked, not assumed.

The publication rules work on a blob's text. :func:`keep_json` reads the blob again
afterwards, and a copy that would no longer parse, or not load as the step JSON it was,
is not published.
"""

from __future__ import annotations

import json


def parses(body: str | bytes) -> bool:
    try:
        json.loads(body)
    except (ValueError, RecursionError):
        return False
    return True


def keep_json(before: bytes, after: bytes) -> bytes:
    """*after*, the scrubbed *before*; ``ValueError`` when it stopped being JSON.

    A step's blob is a canonical object, and a name in place of a key can move the key, so
    such a blob is written in its canonical form again. Keys that became one are refused.
    """
    from opentine._blob_guard import guarded_blob_parse
    from opentine._json_shallow import unique_pairs
    from opentine.kernel import _parse_int, canonical_json

    if after == before or not parses(before):
        return after
    if not after.strip():  # a harness record that is removed whole
        return b"{}" if before.lstrip()[:1] == b"{" else b"null"
    if not parses(after):
        raise ValueError("publication redaction would leave JSON that does not parse; "
                         "the copy is not published")  # fmt: skip
    try:
        guarded_blob_parse(before)
    except ValueError:  # JSON, and no step blob
        return after
    try:
        found = json.loads(after, parse_int=_parse_int, object_pairs_hook=unique_pairs)
    except ValueError:
        raise ValueError("publication redaction collapsed distinct object keys") from None
    return canonical_json(found)


__all__ = ["keep_json", "parses"]
