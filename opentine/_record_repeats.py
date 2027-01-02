"""Which recorded exchanges only fetched a response that another one already paid for.

A client polls a background response: every fetch answers with the whole reply, usage
included, but the provider bills the response once. Two replies are the same response
only when a request names its id in the address (``GET /v1/responses/resp_1``, or its
``/cancel``); two calls that each got a reply are two calls, whatever ids they carry.
Every exchange stays recorded: a repeat becomes a ``tool`` step without usage.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from opentine._record_parse import reply_bodies
from opentine._record_proxy import UPSTREAMS

FETCH = "fetch_response"
_FETCHED = re.compile(r"/(?:responses|chat/completions)/([^/]+)(?:/[^/]+)?/?\Z")
#: Addresses in the place of an id that are calls of their own.
_CALLS = frozenset({"compact", "input_tokens"})


def _fetched(record: dict[str, Any]) -> str | None:
    """The response id that the request's address names."""
    path = str(record.get("path") or "").split("?", 1)[0]
    found = _FETCHED.search(path)
    return found[1] if found and found[1] not in _CALLS else None


def _read(record: dict[str, Any]) -> tuple[str | None, int]:
    """``(id, rank)`` of the reply: 2 is final usage, 1 usage so far, 0 none."""
    name, usage, status = None, None, None
    for body in reply_bodies(record):
        found = body.get("id")
        name = name or (found if isinstance(found, str) and found else None)
        usage = body.get("usage") or usage
        status = body.get("status") or status
    if not isinstance(usage, dict):
        return name, 0
    return name, 1 if status in ("queued", "in_progress") else 2


def repeats(records: Sequence[dict[str, Any]]) -> dict[int, str]:
    """``{index: response id}`` of the exchanges in *records* (oldest first) not to bill."""
    openai = [i for i, r in enumerate(records) if UPSTREAMS[r["upstream"]][3] == "openai"]
    asked = {i: name for i in openai if (name := _fetched(records[i]))}
    if not asked:
        return {}
    fetches: dict[tuple[str, str, str], list[int]] = {}
    calls: dict[tuple[str, str, str], list[int]] = {}
    ranks = {}
    for index in openai:
        record = records[index]
        name, ranks[index] = _read(record)
        fetched = asked.get(index)
        if fetched and name not in (None, fetched):
            continue  # it answered with something else
        if fetched or name:
            key = (record["upstream"], str(record.get("host") or ""), fetched or name or "")
            (fetches if fetched else calls).setdefault(key, []).append(index)
    found = {}
    for key, indexes in fetches.items():
        made = calls.get(key, [])
        if len(made) > 1:  # a server that reuses ids: each call is billed as it stands
            members, paid = indexes, any(ranks[index] for index in made)
        else:
            members, paid = sorted([*made, *indexes]), False
        kept = None if paid else max(members, key=ranks.__getitem__)  # the first of the best
        found.update({index: key[2] for index in members if index != kept})
    return found


def without_usage(args: dict[str, Any], response: str) -> dict[str, Any]:
    """``add_step`` arguments *args* of a repeat of *response*: recorded, not billed."""
    info = {"name": FETCH, "repeat_of": response}
    return {**args, "usage": None, "tool_info": info}


__all__ = ["FETCH", "repeats", "without_usage"]
