"""Dataset taints, derivations and audits (0.92): three claim conventions.

No object kind and no ``tine verify`` code is added: each record is an
**attestation** whose claim names its convention (docs/DATA-LINEAGE.md), held
by a ``dataset-record:`` row that ``tine repo hold release`` refuses. Readers
(:mod:`opentine._data_status`) scan the object store for every record, held
or not, so dropping a hold row hides nothing.

``opentine.dataset-taint/1``
    ``{"source": {"kind": "run", "id": RUN} | {"kind": "dataset", "digest": D}
    | {"kind": "external", "uri": URI}, "reason", "tainter", "at"}``. A taint
    only refuses, so any signed key but an ``optimizer`` key may write one.
``opentine.dataset-derivation/1``
    ``{"op": "import"|"generate"|"subset"|"reencode"|"mix", "inputs": [D],
    "output": D, "count": N, "fingerprints": [...], "source": URI | null,
    "producing_runs": [RUN], "self_generated": bool, "deriver", "at"}``.
    ``generate`` names the runs that produced the data (the provenance its
    self-generated mark is bound to); ``import`` names the external source.
    ``self_generated`` is what the writer computed; readers recompute it and
    never trust a claimed ``false``.
``opentine.dataset-audit/1``
    an independent review of a seeded sample of one dataset:
    ``{"dataset": D, "count": N, "reveal": HEX, "positions": [i],
    "rejected": [i], "verdict": "pass"|"fail", "auditor", "at"}``. The seed is
    SHA-256 of the domain, the digest and ``reveal`` -- the auditor's Ed25519
    signature over the domain and digest -- so nobody without the auditor key
    can know the sample before the audit, and the auditor has no choice of it.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from opentine import _containment_records as records
from opentine.repository._holds import DATASET_RECORD

TAINT = "opentine.dataset-taint/1"
DERIVATION = "opentine.dataset-derivation/1"
AUDIT = "opentine.dataset-audit/1"
CONVENTIONS = (TAINT, DERIVATION, AUDIT)
OPS = ("import", "generate", "subset", "reencode", "mix")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
RUN_RE = re.compile(r"run:sha256:[0-9a-f]{64}")
MIN_SAMPLE = 20
_DOMAIN = AUDIT.encode("utf-8") + b"\x00"


def _refuse_optimizer(repo: Any, key: Any, what: str) -> str:
    from opentine._dataset_version import _is_optimizer

    signer = records.fingerprint(key)
    if _is_optimizer(repo, signer):
        raise PermissionError(f"refusing to {what}: the signer is an optimizer key "
                              "(or the key-role policy is unreadable)")  # fmt: skip
    return signer


def normal_uri(uri: str) -> str:
    import unicodedata

    return unicodedata.normalize("NFKC", uri).strip().casefold().rstrip("/")


def taint(
    repo: Any,
    source: dict[str, str],
    reason: str,
    key: Any,
    at: str,
    *,
    described: dict[str, Any] | None = None,
) -> str:
    """Sign and hold a taint on a run, a dataset digest or an external source; with the
    dataset *described*, its item fingerprints too, so copies taint by content."""
    kind = source.get("kind")
    if kind == "run" and RUN_RE.fullmatch(source.get("id") or ""):
        source = {"kind": "run", "id": source["id"]}
    elif kind == "dataset" and DIGEST_RE.fullmatch(source.get("digest") or ""):
        source = {"kind": "dataset", "digest": source["digest"]}
    elif kind == "external" and (source.get("uri") or "").strip():
        source = {"kind": "external", "uri": source["uri"].strip()}
    else:
        raise ValueError("a taint source is a run:sha256: oid, a sha256: dataset digest or a URI")
    if not reason.strip():
        raise ValueError("a taint needs a reason")
    signer = _refuse_optimizer(repo, key, "taint")
    claim = {"convention": TAINT, "source": source, "reason": reason, "tainter": signer,
             "at": at}  # fmt: skip
    if described is not None:
        if kind != "dataset" or described["digest"] != source["digest"]:
            raise ValueError("the described dataset is not the tainted digest")
        claim["fingerprints"] = list(described["fingerprints"])
    ref = source.get("id") or source.get("digest") or normal_uri(source["uri"])
    anchor = records.anchor(repo, "dataset-taint", f"taint {kind} {ref}")
    tag = hashlib.sha256(ref.encode("utf-8")).hexdigest()[:16]
    return records.record(repo, anchor, claim, key, f"{DATASET_RECORD}taint:{tag}:{anchor}")


def derive(repo: Any, op: str, described: dict[str, Any], key: Any, at: str, *,
           inputs: list[str] = (), source: str | None = None,
           producing_runs: list[str] = ()) -> dict[str, Any]:  # fmt: skip
    """Sign and hold how the dataset *described* (:func:`describe`) was made."""
    from opentine._data_status import status

    inputs, runs = sorted(set(inputs)), sorted(set(producing_runs))
    if op not in OPS:
        raise ValueError(f"the derivation op is one of {', '.join(OPS)}")
    if not all(DIGEST_RE.fullmatch(d) for d in inputs) or described["digest"] in inputs:
        raise ValueError("inputs are sha256: dataset digests other than the output")
    if not all(RUN_RE.fullmatch(r) for r in runs):
        raise ValueError("producing runs are run:sha256: oids")
    if (op == "generate") != bool(runs):
        raise ValueError("generate names its producing runs (--from-run); no other op does")
    if (op == "import") != bool(source and source.strip()):
        raise ValueError("import names its external source (--source); no other op does")
    if op in ("subset", "reencode", "mix") and not inputs:
        raise ValueError(f"{op} names its input datasets (--input)")
    if op == "mix" and len(inputs) < 2:
        raise ValueError("mix names at least two input datasets")
    for run in runs:
        if not repo.has(run):
            raise KeyError(f"run {run} is not in the repository")
    signer = _refuse_optimizer(repo, key, "record a derivation")
    claim = {"convention": DERIVATION, "op": op, "inputs": inputs,
             "output": described["digest"], "count": described["count"],
             "fingerprints": described["fingerprints"],
             "source": source.strip() if source else None, "producing_runs": runs,
             "self_generated": False, "deriver": signer, "at": at}  # fmt: skip
    claim["self_generated"] = bool(runs) or status(repo, described, pending=claim)[
        "self_generated"]["marked"]  # fmt: skip
    anchor = records.anchor(repo, "dataset-derivation", f"{op} {described['digest']}")
    hold = f"{DATASET_RECORD}derivation:{described['digest'][7:23]}:{anchor}"
    return {"record": records.record(repo, anchor, claim, key, hold), "claim": claim}


def audit_reveal(key: Any, digest: str) -> str:
    return key.sign(_DOMAIN + digest.encode("ascii")).hex()


def sample(digest: str, reveal: str, count: int, size: int) -> list[int]:
    """The audited positions: the *size* lowest-ranked of ``range(count)`` under the seed."""
    seed = hashlib.sha256(_DOMAIN + digest.encode("ascii") + b"\x00" + bytes.fromhex(reveal))
    rank = sorted(
        range(count), key=lambda i: hashlib.sha256(seed.digest() + i.to_bytes(8, "big")).digest()
    )
    return sorted(rank[: min(size, count)])  # fmt: skip


def audit(repo: Any, described: dict[str, Any], key: Any, at: str, *, size: int = MIN_SAMPLE,
          rejected: list[int] = ()) -> dict[str, Any]:  # fmt: skip
    """Sign and hold an auditor's review of the seeded sample of a dataset."""
    if size < MIN_SAMPLE:
        raise ValueError(f"an audit sample is at least {MIN_SAMPLE} items (or all of them)")
    signer = _refuse_optimizer(repo, key, "audit")
    reveal = audit_reveal(key, described["digest"])
    positions = sample(described["digest"], reveal, described["count"], size)
    bad = sorted(set(rejected))
    if set(bad) - set(positions):
        raise ValueError("rejected positions must be audited positions (tine dataset audit "
                         "--show-sample lists them)")  # fmt: skip
    claim = {"convention": AUDIT, "dataset": described["digest"], "count": described["count"],
             "reveal": reveal, "positions": positions, "rejected": bad,
             "verdict": "fail" if bad else "pass", "auditor": signer, "at": at}  # fmt: skip
    anchor = records.anchor(repo, "dataset-audit", f"audit {described['digest']}")
    hold = f"{DATASET_RECORD}audit:{described['digest'][7:23]}:{anchor}"
    return {"record": records.record(repo, anchor, claim, key, hold), "claim": claim}


def audit_holds(repo: Any, row: dict[str, Any]) -> str | None:
    """``None`` when an audit record verifies; else why it does not count."""
    from opentine._signing_pins import key_fingerprint

    claim = row["claim"]
    if not row["signed"]:
        return "the audit is not signed by the key it names"
    state = records.role_state(repo, row["signer"], "auditor")
    rejects = claim.get("verdict") == "fail" and state.startswith("unverified: a revoked")
    if state != "verified" and not rejects:  # a revocation does not lift a rejection
        return "the audit signer is not a pinned auditor key (or is an optimizer key)"
    try:
        public = repo.get(row["oid"]).payload()["signature"]["public_key"]
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        raw = bytes.fromhex(public)
        if key_fingerprint(raw) != row["signer"]:
            return "the audit key is not its signer"
        digest, count = claim["dataset"], claim["count"]
        message = _DOMAIN + digest.encode("ascii")
        Ed25519PublicKey.from_public_bytes(raw).verify(bytes.fromhex(claim["reveal"]), message)
        want = sample(digest, claim["reveal"], count, len(claim["positions"]))
    except Exception:  # noqa: BLE001 - any malformed audit does not count
        return "the audit's sample reveal does not verify"
    if want != claim["positions"] or len(want) < min(MIN_SAMPLE, count):
        return "the audited positions are not the seeded sample"
    if set(claim.get("rejected") or []) - set(want):
        return "the audit rejects positions it did not sample"
    if claim.get("verdict") != ("fail" if claim.get("rejected") else "pass"):
        return "the audit verdict does not follow from its findings"
    return None


def scan(repo: Any) -> dict[str, list[dict[str, Any]]]:
    """Every signed record by convention (held or not), sorted by id."""
    out: dict[str, list[dict[str, Any]]] = {c: [] for c in CONVENTIONS}
    for row in records.scan(repo, CONVENTIONS):
        if row["signed"] and row["claim"] is not None:
            out[row["claim"]["convention"]].append(row)
    return out


__all__ = [
    "AUDIT",
    "CONVENTIONS",
    "DERIVATION",
    "MIN_SAMPLE",
    "OPS",
    "TAINT",
    "audit",
    "audit_holds",
    "audit_reveal",
    "derive",
    "normal_uri",
    "sample",
    "scan",
    "taint",
]
