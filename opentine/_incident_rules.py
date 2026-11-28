"""Incident deadline rules: per-jurisdiction reporting windows as data (0.96).

A rules file is ``opentine/data/incident-rules/NAME.json``
(``opentine-incident-rules/1``): a profile name, its sources, the same draft
notice every compliance profile carries, and rules. A rule names the incident
categories it covers, a window in hours counted from ``discovered_at``, and the
UTC instant range it is in effect for (``effective_from`` inclusive,
``effective_until`` exclusive or ``null``). ``date_status`` says whether the
dates were confirmed against the primary text; none is, until counsel review.

:func:`clocks` is pure: the deadlines of one incident under the named profiles,
given ``now`` (milliseconds, injected). A rule whose range does not contain the
discovery instant is reported ``not-in-effect``, never silently dropped. The
clocks are a reminder of a deadline; OpenTine files nothing anywhere.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from opentine._compliance import NOTICE

FORMAT = "opentine-incident-rules/1"
CATEGORIES = (
    "critical-safety-incident",
    "imminent-risk-of-death-or-serious-injury",
    "critical-infrastructure-disruption",
    "serious-cybersecurity-breach",
    "death",
    "serious-harm",
)
_DIR = Path(__file__).resolve().parent / "data" / "incident-rules"
_TOP = {"format", "profile", "title", "jurisdiction", "notice", "counsel_review", "sources",
        "rules"}  # fmt: skip
_RULE = {"id", "cite", "categories", "hours", "effective_from", "effective_until", "date_status",
         "note"}  # fmt: skip
WHEN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
MAX_BYTES = 256 * 1024


class RulesError(ValueError):
    """A rules file that is missing, unreadable or not a valid rules file."""


def utc_ms(text: Any) -> int | None:
    """Milliseconds for a strict ``YYYY-MM-DDTHH:MM:SSZ`` instant; ``None`` otherwise."""
    from datetime import UTC, datetime

    if not isinstance(text, str) or not WHEN.fullmatch(text):
        return None
    try:
        return int(datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp()
                   * 1000)  # fmt: skip
    except ValueError:
        return None


def rfc3339(ms: int) -> str:
    from opentine._utc import rfc3339_utc

    return rfc3339_utc(ms / 1000)


def available() -> list[str]:
    return sorted(p.stem for p in _DIR.glob("*.json")) if _DIR.is_dir() else []


def validate(data: Any, source: str = "<rules>") -> dict[str, Any]:
    def bad(why: str) -> RulesError:
        return RulesError(f"{source}: {why}")

    if not isinstance(data, dict) or set(data) != _TOP or data["format"] != FORMAT:
        raise bad(f"a rules file is {FORMAT} with exactly the keys {sorted(_TOP)}")
    if data["notice"] != NOTICE or data["counsel_review"] not in ("outstanding", "recorded"):
        raise bad(f"notice must be {NOTICE!r} and counsel_review outstanding or recorded")
    if not all(isinstance(data[k], str) and data[k].strip() for k in ("profile", "title")):
        raise bad("profile and title are non-empty strings")
    if not isinstance(data["sources"], list) or not data["sources"]:
        raise bad("sources is a non-empty list")
    rules = data["rules"]
    if not isinstance(rules, list) or not rules:
        raise bad("rules is a non-empty list")
    seen: set[str] = set()
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != _RULE or rule["id"] in seen:
            raise bad(f"each rule has exactly the keys {sorted(_RULE)} and a unique id")
        seen.add(rule["id"])
        cats = rule["categories"]
        if not isinstance(cats, list) or not cats or set(cats) - set(CATEGORIES):
            raise bad(f"rule {rule['id']!r}: categories come from {list(CATEGORIES)}")
        hours = rule["hours"]
        if type(hours) is not int or not 0 < hours <= 24 * 366:
            raise bad(f"rule {rule['id']!r}: hours is a positive integer")
        start, until = utc_ms(rule["effective_from"]), rule["effective_until"]
        end = None if until is None else utc_ms(until)
        if start is None or (until is not None and (end is None or end <= start)):
            raise bad(f"rule {rule['id']!r}: effective dates are UTC instants, from < until")
        if rule["date_status"] not in ("confirmed", "unconfirmed"):
            raise bad(f"rule {rule['id']!r}: date_status is confirmed or unconfirmed")
    return data


def load(name: str) -> dict[str, Any]:
    """The named rules file; refused (fail closed) when absent or invalid."""
    from opentine import _json_shallow

    path = _DIR / f"{name}.json"
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", name) or not path.is_file():
        raise RulesError(f"no incident rules {name!r}; known: {', '.join(available())}")
    data = path.read_bytes()
    if len(data) > MAX_BYTES:
        raise RulesError(f"{path.name}: too large")
    try:
        parsed = _json_shallow.loads(data)
    except ValueError as exc:
        raise RulesError(f"{path.name}: not JSON: {exc}") from exc
    return validate(parsed, path.name)


def clocks(discovered_ms: int, categories: list[str], profiles: dict[str, dict[str, Any]],
           now_ms: int) -> list[dict[str, Any]]:  # fmt: skip
    """One row per rule of each profile that covers one of *categories*."""
    rows = []
    for name, data in sorted(profiles.items()):
        for rule in data["rules"]:
            if not set(rule["categories"]) & set(categories):
                continue
            start = utc_ms(rule["effective_from"])
            end = None if rule["effective_until"] is None else utc_ms(rule["effective_until"])
            row = {"profile": name, "rule": rule["id"], "cite": rule["cite"],
                   "hours": rule["hours"], "effective_from": rule["effective_from"],
                   "effective_until": rule["effective_until"],
                   "date_status": rule["date_status"], "deadline": None,
                   "remaining_s": None}  # fmt: skip
            if discovered_ms < start or (end is not None and discovered_ms >= end):
                rows.append({**row, "status": "not-in-effect"})
                continue
            deadline = discovered_ms + rule["hours"] * 3_600_000
            left = (deadline - now_ms) // 1000
            rows.append({**row, "deadline": rfc3339(deadline), "remaining_s": max(0, left),
                         "status": "open" if left > 0 else "elapsed"})  # fmt: skip
    return rows


__all__ = ["CATEGORIES", "FORMAT", "RulesError", "available", "clocks", "load", "rfc3339",
           "utc_ms", "validate"]  # fmt: skip
