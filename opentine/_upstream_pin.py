"""Pin a grader, harness or scorer with its upstream provenance checked (0.95).

``tine export upstream --role ROLE --subject FILE --provenance BUNDLE
--policy POLICY --key-file KEY`` hashes the pinned file, checks the upstream SLSA
provenance against the owner policy (:mod:`opentine._upstream_verify`) and
signs an attestation whose claim follows ``opentine.upstream-pin/1``::

    {"convention": "opentine.upstream-pin/1", "role": "grader"|"harness"|"scorer",
     "name": FILE NAME, "subject_sha256": HEX, "provenance_sha256": HEX|null,
     "policy_sha256": HEX|null, "status": "verified"|"unverified",
     "finding": CODE|null, "required": bool, "builder": ID|null,
     "source_repo": REPO|null, "at": TIME}

The record is held (``custody:provenance:upstream:``) so a loop cannot delete
it. The check is **required** under ``profile = "rsi"`` or the trust bundle's
pinned ``data.upstream_provenance`` rule (a bundle that does not verify turns
it on): then any finding, and a missing provenance or policy, refuses and
nothing is recorded. Otherwise a finding is ``advisory:``-prefixed and the pin
is recorded ``unverified`` (owner decision D12: advisories never block).

:func:`pin_dependency` is what a SLSA export reads: only a ``verified`` pin,
signed by its signer, who holds a pinned ``runner``, ``scorer`` or ``policy``
role and is not an ``optimizer`` key, becomes a resolved dependency.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine._export_dsse import ExportError, sha256_file

CONVENTION = "opentine.upstream-pin/1"
HOLD = "custody:provenance:upstream:"
ROLES = ("grader", "harness", "scorer")
SIGNER_ROLES = ("runner", "scorer", "policy")


def required(store: Path | None, profile: str | None) -> bool:
    from opentine._data_rules import rules

    return bool(rules(store, profile).get("upstream_provenance"))


def pin(repo: Any, *, role: str, subject: Path, provenance: Path | None, policy: Path | None,
        key: Any, at: str, profile: str | None = None) -> dict[str, Any]:  # fmt: skip
    from opentine import _containment_records as records
    from opentine._upstream_verify import check, load_policy

    if role not in ROLES:
        raise ExportError("upstream.role", f"--role is one of {', '.join(ROLES)}")
    digest = sha256_file(subject)
    must = required(repo.path, profile)
    facts: dict[str, Any] = {}
    finding: ExportError | None = None
    if provenance is None or policy is None:
        finding = ExportError("upstream.missing", "no upstream provenance and owner policy given")
    else:
        try:
            facts = check(Path(provenance).read_bytes(),
                          load_policy(Path(policy).read_bytes()), digest)  # fmt: skip
        except ExportError as exc:
            finding = exc
    if finding is not None and must:
        raise finding
    claim = {"convention": CONVENTION, "role": role, "name": Path(subject).name,
             "subject_sha256": digest,
             "provenance_sha256": sha256_file(provenance) if provenance else None,
             "policy_sha256": sha256_file(policy) if policy else None,
             "status": "unverified" if finding else "verified",
             "finding": finding.code if finding else None, "required": must,
             "builder": facts.get("builder"), "source_repo": facts.get("source_repo"),
             "at": at}  # fmt: skip
    target = records.anchor(repo, "upstream-pin", f"{role} {claim['name']} {digest}")
    oid = records.record(repo, target, claim, key, f"{HOLD}{role}:{digest}")
    advisories = [f"advisory:{finding.code}"] if finding else []
    return {"record": oid, "pin": claim, "advisories": advisories}


def pins(repo: Any) -> list[dict[str, Any]]:
    """Every upstream pin record, held or not, as ``_containment_records.read`` rows."""
    from opentine import _containment_records as records

    return records.scan(repo, (CONVENTION,))


def pin_dependency(oid: str, repo: Any) -> dict[str, Any]:
    """A SLSA resolved dependency for the pin record *oid*, or ``ExportError``."""
    from opentine import _containment_records as records

    row = records.read(repo, oid) if repo is not None else {"signed": False, "claim": None}
    claim = row["claim"] or {}
    if not row["signed"] or claim.get("convention") != CONVENTION:
        raise ExportError("slsa.upstream-unverified", f"{oid} is not a signed upstream pin")
    if claim.get("status") != "verified":
        raise ExportError("slsa.upstream-unverified",
                          f"{oid} pins {claim.get('name')} without verified provenance "
                          f"({claim.get('finding')})")  # fmt: skip
    states = [records.role_state(repo, row["signer"], r) for r in SIGNER_ROLES]
    if "verified" not in states:
        raise ExportError("slsa.upstream-unverified", f"{oid}: {states[0]}")
    return {"uri": f"{claim['role']}:{claim['name']}", "name": f"upstream-{claim['role']}",
            "digest": {"sha256": claim["subject_sha256"]}}  # fmt: skip


__all__ = ["CONVENTION", "HOLD", "ROLES", "pin", "pin_dependency", "pins", "required"]
