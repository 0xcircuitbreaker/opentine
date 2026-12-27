"""Issue records (0.94): what a loop is asked to fix, as a signed claim.

``tine issue record`` signs an **attestation** (no new object kind) whose claim
follows ``opentine.issue/1`` and holds it under a ``dataset-record:issue:`` row
that ``tine repo hold release`` refuses::

    {"convention": "opentine.issue/1", "issue": "iss-HEX16", "title": T,
     "evidence": [RUN, ...],             # sorted, distinct, at least one
     "recipe": null | {"corpus_digest", "backend", "k", "seed", "cluster"},
     "recipe_digest": null | "sha256:HEX",
     "labeller": null | {"model", "digest", "plugin"},
     "fingerprints": ["t:HEX32", ...],   # text of the evidence runs
     "source": "runs" | "cluster" | "feedback" | "sweep", "recorder": FP, "at": T}

The issue id is ``iss-`` and the first 16 hex digits of SHA-256 over the domain
and the canonical JSON of the evidence and the recipe digest, so the same
evidence under the same clustering recipe is the same issue. The recipe digest
covers the ``transcripts cluster`` parameters (corpus digest, embedding
backend, ``k``, seed) and the cluster id; the labeller is the provenance of the
model that named the cluster (a plugin supplies it; nothing is labelled
built in). ``fingerprints`` are the item fingerprints
(:mod:`opentine._data_fingerprint`) of the evidence runs' prompts and final
answers, which the promotion check (:mod:`opentine.promotion.issues`) matches
against eval items.

An optimizer key may not record an issue (an unreadable key-role policy
counts as one). A reader counts a record only when its signature verifies and
names the key that signed (``used_key_fingerprint``) and that key holds a pinned
``reviewer`` or ``approver`` role in the owner-pinned trust bundle and is not an
optimizer key; any other key (one a loop can make for itself) only *recorded* it.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from opentine import _containment_records as records
from opentine.kernel import canonical_json

CLAIM = "opentine.issue/1"
DOMAIN = b"opentine.issue.v1:"
HOLD = "dataset-record:issue:"
ID_RE = re.compile(r"iss-[0-9a-f]{16}")
RUN_RE = re.compile(r"run:sha256:[0-9a-f]{64}")
SOURCES = ("runs", "cluster", "feedback", "sweep")
MAX_EVIDENCE = 10_000
MAX_TITLE = 200


def recipe_digest(recipe: dict[str, Any] | None) -> str | None:
    if recipe is None:
        return None
    return "sha256:" + hashlib.sha256(DOMAIN + b"recipe:" + canonical_json(recipe)).hexdigest()


def issue_id(evidence: list[str], digest: str | None) -> str:
    body = canonical_json({"evidence": sorted(set(evidence)), "recipe_digest": digest})
    return "iss-" + hashlib.sha256(DOMAIN + body).hexdigest()[:16]


def _texts(repo: Any, run: str) -> list[str]:
    """The prompt and final answers of *run* (``KeyError``/``OSError`` when unreadable)."""
    loaded = repo.load_run(run)
    out = [loaded.user_prompt] if isinstance(loaded.user_prompt, str) else []
    for step in loaded.steps:
        if str(step.kind) == "done":
            out += [v for v in (step.outputs or {}).values() if isinstance(v, str)]
    return out


def run_prints(repo: Any, run: str) -> list[str]:
    """Text fingerprints (``t:``) of one evidence run."""
    from opentine._data_fingerprint import item_fingerprints

    found: set[str] = set()
    for text in _texts(repo, run):
        found |= {fp for fp in item_fingerprints({"text": text}) if fp.startswith("t:")}
    return sorted(found)


def record(repo: Any, *, title: str, evidence: list[str], key: Any, at: str,
           recipe: dict[str, Any] | None = None, labeller: dict[str, Any] | None = None,
           source: str = "runs") -> dict[str, Any]:  # fmt: skip
    """Sign and hold one issue; ``{"issue", "record", "evidence", ...}``."""
    from opentine._dataset_version import _is_optimizer

    runs = sorted(set(evidence))
    if not runs or len(runs) > MAX_EVIDENCE or not all(RUN_RE.fullmatch(r) for r in runs):
        raise ValueError(f"an issue names 1..{MAX_EVIDENCE} evidence runs (run:sha256: oids)")
    if not isinstance(title, str) or not title.strip() or len(title) > MAX_TITLE:
        raise ValueError(f"an issue has a title of 1..{MAX_TITLE} characters")
    if source not in SOURCES:
        raise ValueError(f"source is one of {', '.join(SOURCES)}")
    signer = records.fingerprint(key)
    if _is_optimizer(repo, signer):
        raise PermissionError("refusing: an optimizer key may not record the issue it will be "
                              "asked to fix (or the key-role policy is unreadable)")  # fmt: skip
    prints: set[str] = set()
    for run in runs:
        try:
            prints |= set(run_prints(repo, run))
        except (KeyError, OSError, ValueError) as exc:
            raise ValueError(f"evidence run {run} cannot be read: {exc}") from None
    digest = recipe_digest(recipe)
    ident = issue_id(runs, digest)
    if any(r["issue"] == ident for r in issues(repo)):
        raise ValueError(f"issue {ident} is already recorded")
    claim = {"convention": CLAIM, "issue": ident, "title": title.strip(), "evidence": runs,
             "recipe": recipe, "recipe_digest": digest, "labeller": labeller,
             "fingerprints": sorted(prints), "source": source, "recorder": signer,
             "at": at}  # fmt: skip
    oid = records.record(repo, runs[0], claim, key, f"{HOLD}{ident}")
    return {"issue": ident, "record": oid, "title": claim["title"], "evidence": runs,
            "recipe_digest": digest, "fingerprints": len(prints)}  # fmt: skip


def _valid(claim: dict[str, Any]) -> bool:
    runs = claim.get("evidence")
    return (isinstance(claim.get("issue"), str) and ID_RE.fullmatch(claim["issue"]) is not None
            and isinstance(runs, list) and bool(runs)
            and all(isinstance(r, str) and RUN_RE.fullmatch(r) for r in runs)
            and isinstance(claim.get("fingerprints"), list)
            and all(isinstance(f, str) for f in claim["fingerprints"])
            and claim["issue"] == issue_id(runs, claim.get("recipe_digest"))
            and claim.get("recipe_digest") == recipe_digest(claim.get("recipe")))  # fmt: skip


def issues(repo: Any) -> list[dict[str, Any]]:
    """Every issue record, held or not: ``{"issue", "record", "verification", ...}``."""
    from opentine._dataset_version import _is_optimizer
    from opentine._feedback import is_operator

    out = []
    for row in records.scan(repo, (CLAIM,)):
        c = row["claim"]
        if not _valid(c):
            why = "malformed"
        elif not (row["signed"] and c.get("recorder") == row["signer"]):
            why = "unsigned: the signature does not verify or names another key"
        elif _is_optimizer(repo, row["signer"]):
            why = "unverified: signed by an optimizer key"
        elif not is_operator(repo, row["signer"]):
            why = "recorded: the recorder holds no pinned reviewer or approver role"
        else:
            why = "verified"
        out.append({"issue": c.get("issue"), "record": row["oid"], "verification": why,
                    "title": c.get("title"), "evidence": c.get("evidence"),
                    "recipe_digest": c.get("recipe_digest"), "labeller": c.get("labeller"),
                    "source": c.get("source"), "signer": row["signer"],
                    "at": c.get("at"), "_claim": c})  # fmt: skip
    return sorted(out, key=lambda r: (str(r["issue"]), r["record"]))


def find(repo: Any, ident: str) -> list[dict[str, Any]]:
    """The records naming issue *ident* (any verification)."""
    return [r for r in issues(repo) if r["issue"] == ident]


def public(row: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in row.items() if not k.startswith("_")}


__all__ = ["CLAIM", "HOLD", "ID_RE", "SOURCES", "find", "issue_id", "issues", "public",
           "recipe_digest", "record", "run_prints"]  # fmt: skip
