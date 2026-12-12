"""JSON Schemas for issue records, feedback and issue citations (0.94).

``tine-cli-issue-1`` is the ``tine issue record|list|sweep --json`` output and
``tine-cli-feedback-1`` the ``tine feedback add|import|list --json`` output.
``opentine-issue-1``, ``opentine-feedback-1`` and ``opentine-lineage-addresses-1``
are claim conventions on existing attestations, not object kinds (docs/ISSUES.md).
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import BOOL, INT, OBJ, STR, closed, doc, opt, strs

_ATT = {"type": "string", "pattern": "^attestation:sha256:[0-9a-f]{64}$"}
_D = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
_RUN = {"type": "string", "pattern": "^run:sha256:[0-9a-f]{64}$"}
_RUNS = {"type": "array", "items": _RUN, "minItems": 1}
_ISS = {"type": "string", "pattern": "^iss-[0-9a-f]{16}$"}
_CLASS = {"enum": ["end-user", "operator", "agent"]}
_RATING = {"type": "integer", "minimum": 1, "maximum": 5}
_SOURCE = {"enum": ["runs", "cluster", "feedback", "sweep"]}
_LABELLER = opt(closed(["model", "digest", "plugin"], {"model": STR, "digest": opt(STR),
                                                       "plugin": opt(STR)}))  # fmt: skip
_RECIPE = opt(closed(["corpus_digest", "backend", "k", "seed", "cluster"], {
    "corpus_digest": STR, "backend": OBJ, "k": opt(INT), "seed": INT, "cluster": STR}))  # fmt: skip
_RECORDED = closed(["issue", "record", "title", "evidence", "recipe_digest", "fingerprints"], {
    "issue": _ISS, "record": _ATT, "title": STR, "evidence": _RUNS,
    "recipe_digest": opt(_D), "fingerprints": INT})  # fmt: skip
_ROW = closed(["issue", "record", "verification", "title", "evidence", "recipe_digest",
               "labeller", "source", "signer", "at"], {
    "issue": opt(STR), "record": _ATT, "verification": STR, "title": opt(STR),
    "evidence": {"type": ["array", "null"]}, "recipe_digest": opt(STR),
    "labeller": {"type": ["object", "null"]},
    "source": opt(STR), "signer": opt(STR),
    "at": opt(STR)})  # fmt: skip
_FB = closed(["record", "run", "rating", "class", "claimed_class", "submitter", "signer",
              "signed", "counts", "at"], {
    "record": _ATT, "run": opt(STR), "rating": {"type": ["integer", "null"]}, "class": _CLASS,
    "claimed_class": opt(STR), "submitter": opt(STR), "signer": opt(STR), "signed": BOOL,
    "counts": BOOL, "at": opt(STR)})  # fmt: skip
_SIGNED = closed(
    ["record", "run", "rating", "class", "counts"],
    {"record": _ATT, "run": _RUN, "rating": _RATING, "class": _CLASS, "counts": BOOL},
)


def _head(schema: str, command: str) -> dict[str, Any]:
    return {"schema": {"const": schema}, "command": {"const": command}, "ok": {"const": True}}


_ISSUE_SHAPES = [
    closed(["command", "schema", "ok", *_RECORDED["required"]], {
        **_head("tine-cli-issue/1", "issue record"), **_RECORDED["properties"]}),
    closed(["command", "schema", "ok", "issues"], {
        **_head("tine-cli-issue/1", "issue list"), "issues": {"type": "array", "items": _ROW}}),
    closed(["command", "schema", "ok", "due", "at", "last_at", "runs", "new", "clusters",
            "recorded", "existing"], {
        **_head("tine-cli-issue/1", "issue sweep"), "due": BOOL, "at": STR, "last_at": opt(STR),
        "runs": INT, "new": INT, "clusters": INT,
        "recorded": {"type": "array", "items": _RECORDED}, "existing": INT}),
]  # fmt: skip
_FEEDBACK_SHAPES = [
    closed(["command", "schema", "ok", *_SIGNED["required"]], {
        **_head("tine-cli-feedback/1", "feedback add"), **_SIGNED["properties"]}),
    closed(["command", "schema", "ok", "imported", "refused"], {
        **_head("tine-cli-feedback/1", "feedback import"),
        "imported": {"type": "array", "items": _SIGNED},
        "refused": {"type": "array", "items": closed(["row", "detail"], {"row": STR,
                                                                        "detail": STR})}}),
    closed(["command", "schema", "ok", "feedback", "summary"], {
        **_head("tine-cli-feedback/1", "feedback list"),
        "feedback": {"type": "array", "items": _FB},
        "summary": {"type": "array", "items": closed(["run", "counted", "ignored", "mean"], {
            "run": STR, "counted": INT, "ignored": INT, "mean": opt(STR)})}}),
]  # fmt: skip
_CLAIMS = {
    "opentine-issue-1": closed(
        ["convention", "issue", "title", "evidence", "recipe", "recipe_digest", "labeller",
         "fingerprints", "source", "recorder", "at"], {
        "convention": {"const": "opentine.issue/1"}, "issue": _ISS, "title": STR,
        "evidence": _RUNS, "recipe": _RECIPE, "recipe_digest": opt(_D), "labeller": _LABELLER,
        "fingerprints": strs(), "source": _SOURCE, "recorder": _D, "at": STR}),
    "opentine-feedback-1": closed(
        ["convention", "run", "rating", "note", "class", "submitter", "intake", "signer", "at"], {
        "convention": {"const": "opentine.feedback/1"}, "run": _RUN, "rating": _RATING,
        "note": STR, "class": _CLASS, "submitter": STR,
        "intake": opt(closed(["grant", "agent", "tenant", "intake_sha256", "received_at"], {
            "grant": STR, "agent": STR, "tenant": STR, "intake_sha256": STR,
            "received_at": STR})), "signer": _D, "at": STR}),
    "opentine-lineage-addresses-1": closed(
        ["convention", "variant", "issue", "mutation_run", "signer", "at"], {
        "convention": {"const": "opentine.lineage-addresses/1"}, "variant": _D, "issue": _ISS,
        "mutation_run": _RUN, "signer": _D, "at": STR}),
}  # fmt: skip
SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-issue-1": doc("tine-cli-issue-1", "tine issue record|list|sweep --json",
        "Signed issue records from evidence runs, a seeded transcripts cluster or counted "
        "feedback, their verification, and one scheduled sweep at an injected instant.",
        {"oneOf": _ISSUE_SHAPES}),
    "tine-cli-feedback-1": doc("tine-cli-feedback-1", "tine feedback add|import|list --json",
        "Signed ratings of runs with an identity class recomputed by every reader; agent-class "
        "feedback is listed and never counts.", {"oneOf": _FEEDBACK_SHAPES}),
    **{name: doc(name, name.replace("opentine-", "opentine.").rsplit("-", 1)[0] + "/1 claim",
                 "A claim convention on an existing attestation, not an object kind "
                 "(docs/ISSUES.md).", body) for name, body in _CLAIMS.items()},
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {
    **{f"issue {v}": "tine-cli-issue-1" for v in ("record", "list", "sweep")},
    **{f"feedback {v}": "tine-cli-feedback-1" for v in ("add", "import", "list")},
}

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
