"""JSON Schema for ``tine lineage record|check|graph|why|archive|index|select|bisect --json``.

A CLI output, not an object kind: lineage records are existing attestations
whose claim follows the ``opentine.lineage.variant`` convention (docs/LINEAGE.md).
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import BOOL, INT, STR, closed, doc, opt, strs
from opentine.schemas.defs_lineage_diff import SCHEMAS as DIFF_SCHEMAS
from opentine.schemas.defs_lineage_evolve import OUTPUTS as _EVOLVE
from opentine.schemas.defs_lineage_evolve import SCHEMAS as _EVOLVE_SCHEMAS

_HEX = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
_SHA = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
_SHAS = {"type": "array", "items": _SHA}
_NODE = closed(["variant", "oid", "signer", "signed", "loop", "evidence"],
               {"variant": _SHA, "oid": _SHA, "signer": STR, "signed": BOOL, "loop": STR,
                "evidence": INT})  # fmt: skip
_EDGE = closed(["child", "parent"], {"child": _SHA, "parent": _SHA})
_ANCESTOR = closed(["variant", "depth", "oid", "signer", "signed", "loop"],
                   {"variant": _SHA, "depth": INT, "oid": _SHA, "signer": STR, "signed": BOOL,
                    "loop": STR})  # fmt: skip
_EVIDENCE = closed(["variant", "kind", "ref", "detail"],
                   {"variant": _SHA, "kind": STR, "ref": STR, "detail": STR})  # fmt: skip
_MEMBER = closed(["variant", "signed", "loop", "parents", "children"],
                 {"variant": _SHA, "signed": BOOL, "loop": STR, "parents": INT,
                  "children": INT})  # fmt: skip
_TOTALS = closed(["variants", "signed", "roots", "leaves", "multi_parent", "max_parents"],
                 {"variants": INT, "signed": INT, "roots": INT, "leaves": INT,
                  "multi_parent": INT, "max_parents": INT})  # fmt: skip
_HEAD = {"schema": {"const": "tine-cli-lineage/1"}}
_CODES = ("variant-unknown", "record-invalid", "parent-missing", "cycle", "evidence-missing",
          "decision-mismatch", "signer-untrusted", "score-tainted",
          "memory-quarantined")  # fmt: skip
_SIGNERS = {"enum": ["pinned", "unpinned"]}
_FINDING = closed(
    ["code", "variant", "detail"],
    {"code": {"enum": [f"lineage.{c}" for c in _CODES]}, "variant": _SHA, "detail": STR},
)
_FINDINGS = {"type": "array", "items": _FINDING}
_EVAL = closed(["eval", "verdicts_sha256"], {"eval": _SHA, "verdicts_sha256": _HEX})

_RECORD = closed(["command", "schema", "ok", "variant", "record", "parents", "evals",
                  "decision"], {
    **_HEAD, "command": {"const": "lineage record"}, "ok": {"const": True}, "variant": _SHA,
    "record": STR, "parents": _SHAS, "evals": {"type": "array", "items": _EVAL},
    "decision": opt(closed(["sha256"], {"sha256": _HEX})),
    "addresses": {"type": "array", "items": closed(["issue", "record"], {  # 0.94
        "issue": {"type": "string", "pattern": "^iss-[0-9a-f]{16}$"},
        "record": STR})}})  # fmt: skip
_CHECK = closed(["command", "schema", "ok", "variant", "signers", "ancestors", "findings"], {
    **_HEAD, "command": {"const": "lineage check"}, "ok": BOOL, "variant": _SHA,
    "signers": _SIGNERS, "decisions": _SIGNERS,
    "ancestors": _SHAS, "findings": _FINDINGS})  # fmt: skip

_GRAPH = closed(["command", "schema", "nodes", "edges", "missing_parents", "cyclic",
                 "graph_sha256"], {
    **_HEAD, "command": {"const": "lineage graph"}, "nodes": {"type": "array", "items": _NODE},
    "edges": {"type": "array", "items": _EDGE}, "missing_parents": _SHAS, "cyclic": _SHAS,
    "graph_sha256": _HEX})  # fmt: skip
_WHY = closed(["command", "schema", "variant", "depth", "ancestors", "evidence", "summary",
               "missing_parents", "truncated", "store_checked", "visited", "ok", "signers",
               "findings"], {
    **_HEAD, "command": {"const": "lineage why"}, "variant": _SHA, "depth": INT,
    "ok": BOOL, "signers": _SIGNERS, "findings": _FINDINGS,
    "ancestors": {"type": "array", "items": _ANCESTOR},
    "evidence": {"type": "array", "items": _EVIDENCE},
    "summary": {"type": "object", "additionalProperties": strs()},
    "missing_parents": _SHAS, "truncated": BOOL, "store_checked": BOOL,
    "rebuilt": {"const": True},
    "visited": closed(["queries", "rows"], {"queries": INT, "rows": INT})})  # fmt: skip
_ARCHIVE = closed(["command", "schema", "loop", "signed_only", "totals", "members"], {
    **_HEAD, "command": {"const": "lineage archive"}, "loop": opt(STR), "signed_only": BOOL,
    "totals": _TOTALS, "members": {"type": "array", "items": _MEMBER}})  # fmt: skip
_INDEX = closed(["command", "schema", "variants", "edges", "graph_sha256", "path"], {
    **_HEAD, "command": {"const": "lineage index"}, "variants": INT, "edges": INT,
    "graph_sha256": _HEX, "path": STR})  # fmt: skip
_ADVICE = closed(["code", "detail"], {"code": {"const": "advisory:selection.rule-changed"},
                                       "detail": STR})  # fmt: skip
_SELECT = closed(["command", "schema", "ok", "selection", "record", "candidates", "rejected",
                  "plan_sha256", "advisories"], {
    **_HEAD, "command": {"const": "lineage select"}, "ok": {"const": True}, "selection": _HEX,
    "record": STR, "candidates": INT, "rejected": INT, "plan_sha256": opt(_HEX),
    "advisories": {"type": "array", "items": _ADVICE}})  # fmt: skip
_STEP = closed(["variant", "value", "regressed"],
               {"variant": _SHA, "value": opt(STR), "regressed": opt(BOOL)})  # fmt: skip
_BISECT_CODES = ("not-ancestor", "gap", "no-metric")
_BFINDING = closed(["code", "variant", "detail"], {
    "code": {"enum": [f"lineage-bisect.{c}" for c in _BISECT_CODES]}, "variant": STR,
    "detail": STR})  # fmt: skip
_BISECT = closed(["command", "schema", "ok", "good", "bad", "metric", "tolerance", "baseline",
                  "path", "first_regressed", "findings"], {
    **_HEAD, "command": {"const": "lineage bisect"}, "ok": BOOL, "good": STR, "bad": STR,
    "metric": {"enum": ["pass_rate", "score"]}, "tolerance": STR, "baseline": opt(STR),
    "path": {"type": "array", "items": _STEP}, "first_regressed": opt(_SHA),
    "findings": {"type": "array", "items": _BFINDING}})  # fmt: skip

_STAGE = closed(["name", "metric", "comparator", "threshold"], {
    "name": STR, "metric": STR, "comparator": {"enum": [">=", ">", "<=", "<"]},
    "threshold": STR})  # fmt: skip
_CANDIDATE = closed(["variant", "verdict", "stage", "reason"], {
    "variant": _SHA, "verdict": {"enum": ["accepted", "rejected"]}, "stage": opt(STR),
    "reason": STR})  # fmt: skip
_SELECTION = closed(["convention", "selection_run", "parents", "generation", "loop",
                     "plan_sha256", "selector_artifact", "stages", "candidates",
                     "rejects_segment"], {
    "convention": {"const": "opentine.lineage.selection"},
    "selection_run": {"type": "string", "pattern": "^run:sha256:[0-9a-f]{64}$"},
    "parents": _SHAS, "generation": opt(STR), "loop": opt(STR), "plan_sha256": opt(_HEX),
    "selector_artifact": opt(_SHA), "stages": {"type": "array", "items": _STAGE},
    "candidates": {"type": "array", "minItems": 1, "items": _CANDIDATE},
    "rejects_segment": opt(closed(["root", "count"], {"root": _HEX, "count": INT}))})  # fmt: skip

SCHEMAS: dict[str, dict[str, Any]] = {
    "opentine-lineage-selection-1": doc("opentine-lineage-selection-1",
        "opentine.lineage.selection claim",
        "The claim of an attestation recording one selection step (0.92): every candidate "
        "considered, accepted and rejected with a reason and the cascade stage that dropped "
        "it, the stages' metrics and thresholds, the selector artifact, the eval plan it is "
        "under and, for bulk rejects, a Merkle root and count.",
        _SELECTION),
    "tine-cli-lineage-1": doc("tine-cli-lineage-1",
        "tine lineage record|check|graph|why|archive|index|select|bisect --json",
        "The self-modification lineage of a self-improving agent loop. `record` names the "
        "variant id it signed (claim convention `opentine.lineage.variant`), the record file, "
        "its parents, justifying evals and cited decision. `check` walks the variant's "
        "ancestry over the lineage folder: `ancestors` in depth-first order, `findings` each "
        "a `lineage.*` code about one variant; `ok` only when there is none (exit 1 "
        "otherwise). `signers` is `pinned` when `.tine/key-roles.toml` or a promotion "
        "policy pins eval signers (an untrusted one is `lineage.signer-untrusted`) and "
        "`unpinned` otherwise: a warning that signers are proven, not trusted. `graph`, "
        "`why`, `archive` and `index` read the derived index "
        "`LINEAGE_FOLDER/index/lineage.sqlite` (rebuildable, never authoritative): `graph` "
        "lists variants and parent edges with `graph_sha256`, equal for equal graphs; `why` "
        "walks one variant to every ancestor and its evidence (evals, judges, dataset "
        "commitments, approvers, policies, decisions), reporting the index rows `visited`, "
        "and carries `check`'s `ok` and `findings` (exit 1 when not ok); `archive` "
        "summarises a population with non-linear parents; `index` builds it. `select` "
        "(0.92) names the selection record it signed (claim convention "
        "`opentine.lineage.selection`: every candidate considered, accepted and rejected, "
        "and the cascade stages) and any `advisory:selection.rule-changed`; `bisect` (0.92) "
        "names the first variant on the path from GOOD to BAD whose metric fell below GOOD's "
        "by more than `tolerance`, and is not `ok` (exit 1) when a record or eval on the "
        "path is missing. `import`, `snapshot` and `resume-check` (0.98, experimental) read "
        "an optimizer checkpoint through an adapter: `import` names the variant and selection "
        "records it signed for every program, accepted and rejected; `snapshot` names the "
        "signed `opentine.lineage.snapshot` record; `resume-check` is `ok` (exit 0) only "
        "when the recomputed program DB equals its one trusted signed snapshot, and lists "
        "each `resume.*` difference otherwise.",
        {"oneOf": [_RECORD, _CHECK, _GRAPH, _WHY, _ARCHIVE, _INDEX, _SELECT, _BISECT, *_EVOLVE]}),
}  # fmt: skip
SCHEMAS.update(DIFF_SCHEMAS)  # 0.88: tine lineage diff
SCHEMAS.update(_EVOLVE_SCHEMAS)  # 0.98: program DB and checkpoint claim
COMMAND_SCHEMAS: dict[str, str] = {
    f"lineage {name}": "tine-cli-lineage-1"
    for name in (
        "record",
        "check",
        "graph",
        "why",
        "archive",
        "index",
        "select",
        "bisect",
        "import",
        "snapshot",
        "resume-check",
    )
}
COMMAND_SCHEMAS["lineage diff"] = "tine-cli-lineage-diff-1"

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
