"""JSON Schemas for ``tine incident`` and ``tine compliance sample`` (0.96).

``tine-cli-incident-1`` and ``tine-cli-report-sample-1`` are CLI outputs.
Incident records and sample commitments are existing attestations under the
claim conventions ``opentine.incident/1`` and ``opentine.report-sample-commit/1``;
the deadline rules are a data file convention (``opentine-incident-rules/1``) and a
drawn sample is a document convention (``opentine.report-sample``). None is an
object kind.
"""

from __future__ import annotations

from typing import Any

from opentine._compliance import NOTICE
from opentine._incident import KEYS, SEVERITIES
from opentine._incident_rules import CATEGORIES
from opentine._schema_defs import BOOL, INT, STR, closed, doc, opt, strs

_ATT = {"type": "string", "pattern": "^attestation:sha256:[0-9a-f]{64}$"}
_WHEN = {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"}
_HEX = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
_NOTICE = {"const": NOTICE}
_REVIEW = {"enum": ["outstanding", "recorded"]}
_CATS = {"type": "array", "items": {"enum": list(CATEGORIES)}}
_CLAIM = closed(list(KEYS), {
    "convention": {"const": "opentine.incident/1"}, "incident": STR, "revision": INT,
    "discovered_at": _WHEN, "recorded_at": _WHEN, "severity": {"enum": list(SEVERITIES)},
    "categories": _CATS, "summary": STR, "evidence": strs(), "profiles": strs(),
    "amends": opt(_ATT), "previous_discovered_at": opt(_WHEN), "reason": STR})  # fmt: skip
_RULE = closed(["id", "cite", "categories", "hours", "effective_from", "effective_until",
                "date_status", "note"], {
    "id": STR, "cite": STR, "categories": _CATS, "hours": INT, "effective_from": _WHEN,
    "effective_until": opt(_WHEN), "date_status": {"enum": ["confirmed", "unconfirmed"]},
    "note": STR})  # fmt: skip
_SOURCE = closed(["id", "title", "url"], {"id": STR, "title": STR, "url": STR})
_RULES = closed(["format", "profile", "title", "jurisdiction", "notice", "counsel_review",
                 "sources", "rules"], {
    "format": {"const": "opentine-incident-rules/1"}, "profile": STR, "title": STR,
    "jurisdiction": STR, "notice": _NOTICE, "counsel_review": _REVIEW,
    "sources": {"type": "array", "minItems": 1, "items": _SOURCE},
    "rules": {"type": "array", "minItems": 1, "items": _RULE}})  # fmt: skip
_CLOCK = closed(["profile", "rule", "cite", "hours", "effective_from", "effective_until",
                 "date_status", "deadline", "remaining_s", "status"], {
    "profile": STR, "rule": STR, "cite": STR, "hours": INT, "effective_from": _WHEN,
    "effective_until": opt(_WHEN), "date_status": STR, "deadline": opt(_WHEN),
    "remaining_s": opt(INT), "status": {"enum": ["open", "elapsed", "not-in-effect"]}})  # fmt: skip
_REV = closed(["record", *KEYS], {"record": _ATT, **_CLAIM["properties"]})
_STATUS = {"incident": STR, "ok": BOOL, "problems": strs(), "clocks_from": opt(_WHEN),
           "now": _WHEN, "files_nothing": {"const": True},
           "revisions": {"type": "array", "items": _REV},
           "clocks": {"type": "array", "items": _CLOCK}}  # fmt: skip
_ROW = closed(["incident", "ok", "revisions", "clocks_from", "open", "elapsed"], {
    "incident": STR, "ok": BOOL, "revisions": INT, "clocks_from": opt(_WHEN), "open": INT,
    "elapsed": INT})  # fmt: skip
_HEAD = {"schema": {"const": "tine-cli-incident/1"}, "notice": _NOTICE}
_PROFILE = closed(["profile", "title", "counsel_review", "rules"], {
    "profile": STR, "title": STR, "counsel_review": _REVIEW,
    "rules": {"type": "array", "items": _RULE}})  # fmt: skip
_INCIDENT = [
    closed(["command", "schema", "notice", "record", "claim"], {
        **_HEAD, "command": {"enum": ["incident record", "incident amend"]}, "record": _ATT,
        "claim": _CLAIM}),
    closed(["command", "schema", "notice", *_STATUS], {
        **_HEAD, "command": {"const": "incident status"}, **_STATUS}),
    closed(["command", "schema", "notice", "incidents"], {
        **_HEAD, "command": {"const": "incident list"},
        "incidents": {"type": "array", "items": _ROW}}),
    closed(["command", "schema", "notice", "profiles"], {
        **_HEAD, "command": {"const": "incident rules"},
        "profiles": {"type": "array", "items": _PROFILE}}),
]  # fmt: skip
_COMMIT = closed(["convention", "sample", "seed_sha256", "size", "population",
                  "population_sha256", "committed_at"], {
    "convention": {"const": "opentine.report-sample-commit/1"}, "sample": STR,
    "seed_sha256": _HEX, "size": INT, "population": STR, "population_sha256": _HEX,
    "committed_at": _WHEN})  # fmt: skip
_DOC = closed(["kind", "notice", "counsel_review", "sample", "commitment", "seed", "seed_sha256",
               "size", "population_sha256", "population", "selected"], {
    "kind": {"const": "opentine.report-sample"}, "notice": _NOTICE,
    "counsel_review": {"const": "outstanding"}, "sample": STR, "commitment": _ATT,
    "seed": {"type": "string", "pattern": "^([0-9a-f]{2})+$"}, "seed_sha256": _HEX, "size": INT,
    "population_sha256": _HEX, "population": strs(), "selected": strs()})  # fmt: skip
_SHEAD = {"schema": {"const": "tine-cli-report-sample/1"}, "notice": _NOTICE}
_SAMPLE = [
    closed(["command", "schema", "notice", "commitment", "claim"], {
        **_SHEAD, "command": {"const": "compliance sample commit"}, "commitment": _ATT,
        "claim": _COMMIT}),
    closed(["command", "schema", "notice", "document", "problems"], {
        **_SHEAD, "command": {"enum": ["compliance sample draw", "compliance sample verify"]},
        "document": opt(_DOC), "problems": strs()}),
]  # fmt: skip
SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-incident-1": doc("tine-cli-incident-1",
        "tine incident record|amend|status|list|rules --json",
        "Signed incident records and the deadline clocks each jurisdiction profile computes from "
        "the earliest signed discovered_at. Nothing is filed. Draft: not legal advice, pending "
        "counsel review.", {"anyOf": _INCIDENT}),
    "tine-cli-report-sample-1": doc("tine-cli-report-sample-1",
        "tine compliance sample commit|draw|verify --json",
        "A seeded report sample: the committed seed's hash, the drawn sample, or the problems "
        "found recomputing it.", {"anyOf": _SAMPLE}),
    "opentine-incident-1": doc("opentine-incident-1", "opentine.incident/1 claim",
        "The claim of an attestation recording an incident: a signed UTC discovered_at, "
        "severity, categories, linked evidence and the deadline profiles; a revision above 0 "
        "amends the previous one and repeats its discovered_at.", _CLAIM),
    "opentine-incident-rules-1": doc("opentine-incident-rules-1",
        "opentine-incident-rules/1 file",
        "Per-jurisdiction incident reporting windows (hours from discovery) with UTC effective "
        "dates. A data file convention shipped in opentine/data/incident-rules.", _RULES),
    "opentine-report-sample-commit-1": doc("opentine-report-sample-commit-1",
        "opentine.report-sample-commit/1 claim",
        "The claim of an attestation committing to the SHA-256 of a report-sample seed before "
        "the sample is drawn.", _COMMIT),
    "opentine-report-sample-1": doc("opentine-report-sample-1", "opentine.report-sample document",
        "A drawn report sample: the revealed seed, the sorted population and the runs the seed "
        "selects, recomputable offline.", _DOC),
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {
    **{f"incident {v}": "tine-cli-incident-1"
       for v in ("record", "amend", "status", "list", "rules")},
    **{f"compliance sample {v}": "tine-cli-report-sample-1" for v in ("commit", "draw", "verify")},
}  # fmt: skip

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
