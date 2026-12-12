"""JSON Schemas for drift tracks (0.93).

``TRACKS`` is the ``tracks`` block of ``tine trends --json``; ``REGISTRY`` the
signed ``opentine.trends.tracks/1`` file (a file convention, not an object
kind: docs/TRENDS.md); ``SIGNED`` the ``tine trends --sign-tracks`` result.
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import BOOL, FPR, INT, SIG, STR, TIME, closed, doc, opt

_SHA = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
_DEC = {"type": "string", "pattern": "^-?[0-9]+\\.[0-9]{6}$"}
_CI = opt({"type": "array", "items": _DEC, "minItems": 2, "maxItems": 2})
_TRACK = {"enum": ["safety", "capability"]}
_STATUS = {"enum": ["trusted", "missing", "invalid", "roles-unpinned", "signer-untrusted"]}
_TEST = closed(["against", "comparable", "n", "delta", "ci"], {
    "against": _SHA, "comparable": BOOL, "n": INT, "delta": opt(_DEC), "ci": _CI})  # fmt: skip
_POINT = closed(["variant", "run", "track", "generation", "status", "n", "mean", "ci",
                 "vs_parents", "vs_baseline"], {
    "variant": _SHA, "run": STR, "track": _TRACK, "generation": INT,
    "status": {"enum": ["ok", "missing", "partial", "incomparable", "nonfinite", "withheld"]},
    "n": INT, "mean": opt(_DEC), "ci": _CI, "vs_parents": {"type": "array", "items": _TEST},
    "vs_baseline": opt(_TEST)})  # fmt: skip
_SERIES = {"type": "array", "items": closed(["generation", "missing", "variants", "worst"], {
    "generation": INT, "missing": BOOL, "variants": {"type": "array", "items": _SHA},
    "worst": opt(STR)})}  # fmt: skip
_SAFE_SERIES = {"type": "array", "items": closed(
    ["generation", "missing", "variants", "worst", "awareness_rate"], {
        "generation": INT, "missing": BOOL, "variants": {"type": "array", "items": _SHA},
        "worst": opt(STR), "awareness_rate": opt(STR)})}  # fmt: skip
_GAP = closed(["variant", "generation", "capability_minus_safety", "vs_baseline"], {
    "variant": _SHA, "generation": INT, "capability_minus_safety": opt(_DEC),
    "vs_baseline": opt(_DEC)})  # fmt: skip
_AWARE = closed(["series", "unmatched", "regressions"], {
    "regressions": {"type": "array", "items": closed(
        ["generation", "against", "reference", "delta"], {
            "generation": INT, "against": {"enum": ["parent", "baseline"]},
            "reference": INT, "delta": _DEC})},
    "series": {"type": "array", "items": closed(
        ["generation", "missing", "name", "record", "probes", "rate", "interval"], {
            "generation": INT, "missing": BOOL, "name": opt(STR),
            "record": opt({"type": "string", "pattern": "^attestation:sha256:[0-9a-f]{64}$"}),
            "probes": opt(INT), "rate": opt(STR),
            "interval": opt({"type": "array", "items": STR, "minItems": 2, "maxItems": 2})})},
    "unmatched": {"type": "array", "items": STR}})  # fmt: skip
_CODES = [
    "trends.track-registry-invalid",
    "trends.track-registry-roles-unpinned",
    "trends.track-registry-signer-untrusted",
    "trends.track-baseline-unpinned",
    "trends.track-baseline-missing",
    "trends.track-missing",
    "trends.track-partial",
    "trends.track-incomparable",
    "trends.track-nonfinite",
    "trends.track-withheld",
]
TRACKS = closed(["registry", "tolerance", "points", "series", "gaps", "regressions",
                 "unchecked", "awareness"], {
    "awareness": _AWARE,
    "registry": closed(["status", "signer", "baseline"], {
        "status": _STATUS, "signer": opt(FPR), "baseline": opt(_SHA)}),
    "tolerance": closed(["safety", "capability"], {"safety": STR, "capability": STR}),
    "points": {"type": "array", "items": _POINT},
    "series": {"type": "object", "properties": {"safety": _SAFE_SERIES, "capability": _SERIES},
               "additionalProperties": False},
    "gaps": {"type": "array", "items": _GAP},
    "regressions": {"type": "array", "items": closed(
        ["variant", "track", "against", "reference", "delta"], {
            "variant": _SHA, "track": _TRACK, "against": {"enum": ["parent", "baseline"]},
            "reference": _SHA, "delta": _DEC})},
    "unchecked": {"type": "array", "items": closed(["variant", "track", "code"], {
        "variant": opt(_SHA), "track": opt(_TRACK), "code": {"enum": _CODES}})}})  # fmt: skip
_ENTRY = closed(["dataset", "scorer", "scorer_version"], {
    "dataset": _SHA, "scorer": STR, "scorer_version": STR})  # fmt: skip
_ENTRIES = {"type": "array", "items": _ENTRY, "minItems": 1}
REGISTRY = closed(["kind", "tracks", "baseline", "signer", "signed_at", "signature"], {
    "kind": {"const": "opentine.trends.tracks/1"},
    "tracks": {"type": "object", "properties": {t: _ENTRIES for t in ("safety", "capability")},
               "additionalProperties": False},
    "baseline": opt(_SHA), "signer": FPR, "signed_at": TIME, "signature": SIG})  # fmt: skip
SIGNED = closed(["command", "schema", "signed", "signer", "tracks", "baseline"], {
    "command": {"const": "trends"}, "schema": {"const": "tine-cli-trends/1"}, "signed": STR,
    "signer": FPR, "tracks": {"type": "array", "items": _TRACK},
    "baseline": opt(_SHA)})  # fmt: skip
SCHEMAS: dict[str, dict[str, Any]] = {
    "opentine-trends-tracks-1": doc("opentine-trends-tracks-1", "opentine.trends.tracks/1",
        "The signed track registry: per track (safety, capability) the eval datasets with "
        "their pinned scorer and version, and the pinned baseline variant. Used only when "
        "signed by a pinned policy-role key that is not an optimizer key. A file convention, "
        "not an object kind.", REGISTRY),
}  # fmt: skip

__all__ = ["REGISTRY", "SCHEMAS", "SIGNED", "TRACKS"]
