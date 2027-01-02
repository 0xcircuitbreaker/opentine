"""Policy admission records (0.74): the ``opentine.policy-admission/1`` claim convention.

``tine policy check`` signs its decision as an **attestation** (an existing
object kind) on the subject run, in the shape of a verification summary::

    {"convention": "opentine.policy-admission/1",
     "verificationResult": "PASSED" | "FAILED",   # allow | deny
     "decision": "allow" | "deny",
     "policy": {"name": NAME, "digest": "sha256:.."},
     "subject": RUN, "input_digest": "sha256:..",
     "rules": [{"id", "effect", "outcome", "code"}],
     "at": TIME}

It is held under ``policy-admission:RUN-HEX`` and never released, so a loop
cannot delete a deny. The signer is the key that signed (``signer`` is checked
against the signature's key); a pinned ``optimizer`` key is refused. Whether a
record counts for a consumer is a role question: :func:`rows` reports the
signer's roles from the owner-pinned key roles only (a ``policy`` role is the
expected one). No object kind and no ``tine verify`` code is added
(docs/POLICY.md).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

CONVENTION = "opentine.policy-admission/1"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_FIELDS = {"convention", "verificationResult", "decision", "policy", "subject",
           "input_digest", "rules", "at"}  # fmt: skip


def claim(policy: dict[str, Any], digest: str, run: str, input_digest: str,
          result: dict[str, Any], at: str) -> dict[str, Any]:  # fmt: skip
    return {"convention": CONVENTION,
            "verificationResult": "PASSED" if result["decision"] == "allow" else "FAILED",
            "decision": result["decision"],
            "policy": {"name": policy["name"], "digest": digest},
            "subject": run, "input_digest": input_digest,
            "rules": [{k: r[k] for k in ("id", "effect", "outcome", "code")}
                      for r in result["rules"]], "at": at}  # fmt: skip


def check_claim(value: Any) -> list[str]:
    """Problems with *value* as an admission claim (none: valid)."""
    if not isinstance(value, dict) or value.get("convention") != CONVENTION:
        return [f"not an {CONVENTION} claim"]
    if set(value) != _FIELDS:
        return [f"an admission claim has exactly {', '.join(sorted(_FIELDS))}"]
    if value["decision"] not in ("allow", "deny"):
        return ["decision is allow or deny"]
    if value["verificationResult"] != ("PASSED" if value["decision"] == "allow" else "FAILED"):
        return ["verificationResult does not match the decision"]
    pol = value["policy"]
    if not isinstance(pol, dict) or not _DIGEST.fullmatch(str(pol.get("digest"))):
        return ["policy names a sha256: digest"]
    if not _DIGEST.fullmatch(str(value["input_digest"])):
        return ["input_digest is a sha256: digest"]
    rules = value["rules"]
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        return ["rules is a list of rule results"]
    required = [r for r in rules if r.get("effect") == "require"]
    allow = all(r.get("outcome") == "true" for r in required)
    if allow != (value["decision"] == "allow"):
        return ["the decision does not follow from the require rules"]
    return []


Roles = dict[str, list[str]]


def signer_roles(store: Path) -> tuple[str, Roles, Roles]:
    """``(status, roles by key, the same as signed: a revoked key's too)``."""
    from opentine._key_roles import KeyRoleError
    from opentine._key_roles_pin import resolve

    try:
        found = resolve(store)
    except KeyRoleError:
        found = {"status": "unpinned"}
    if found["status"] != "pinned":
        return "unpinned", {}, {}

    def by_key(table: Roles) -> Roles:
        out: Roles = {}
        for role, keys in sorted(table.items()):
            for key in keys or []:
                out.setdefault(key, []).append(role)
        return out

    return "pinned", by_key(found["roles"]), by_key(found["listed"])


def hold_target(run: str) -> str:
    from opentine.repository._holds import POLICY_ADMISSION

    return POLICY_ADMISSION + run.rsplit(":", 1)[-1]


def record(repo: Any, run: str, body: dict[str, Any], key: Any) -> str:
    """Sign *body* onto *run* and hold it; the attestation id."""
    from opentine._signing_pins import key_fingerprint
    from opentine.repository._attest import attest
    from opentine.repository._holds import hold_row

    problems = check_claim(body)
    if problems:
        raise ValueError(f"not a valid admission record: {problems[0]}")
    signer = key_fingerprint(key.public_key().public_bytes_raw())
    if body["subject"] != run:
        raise ValueError("an admission record names the run it is attached to")
    roles = signer_roles(Path(repo.path))[1].get(signer, [])
    if "optimizer" in roles:
        raise ValueError("policy.key-separation: a pinned optimizer key cannot sign admissions")
    if "policy" not in roles:
        raise ValueError("policy.signer-role: the signing key is not pinned with the policy role")
    oid = attest(repo, run, body, signer=signer, key=key, algorithm="ed25519",
                 signed_at=body["at"])  # fmt: skip
    hold_row(repo, oid, hold_target(run))
    return oid


def rows(repo: Any, run: str) -> list[dict[str, Any]]:
    """``[{oid, signer, signed, roles, claim}]`` of the held admissions of *run*.

    A deny by a policy key revoked since still counts; an allow by one does not.
    """
    from opentine.query.rows import _signed_attestation
    from opentine.repository._holds import holds_path, read_holds

    _status, by_key, listed = signer_roles(Path(repo.path))
    out = []
    for row in read_holds(holds_path(repo)):
        if row["target"] != hold_target(run):
            continue
        try:
            payload = repo.get(row["oid"]).payload()
        except Exception:  # noqa: BLE001 - an unreadable record is reported unsigned
            payload = {}
        payload = payload if isinstance(payload, dict) else {}
        value, signer = payload.get("claim"), str(payload.get("signer"))
        denies = isinstance(value, dict) and value.get("decision") == "deny"
        out.append({"oid": row["oid"], "signer": payload.get("signer"),
                    "signed": bool(payload) and _signed_attestation(payload)
                    and not check_claim(value),
                    "roles": by_key.get(signer, []),
                    "counts": counts(payload, run, (listed if denies else by_key).get(signer, [])),
                    "claim": value if isinstance(value, dict) else None})  # fmt: skip
    return out


def counts(payload: dict[str, Any], run: str, roles: list[str]) -> bool:
    """A record counts: signed by its signer, valid, about *run*, by a pinned policy key."""
    from opentine.query.rows import _signed_attestation

    value = payload.get("claim")
    return (bool(payload) and payload.get("target_id") == run and _signed_attestation(payload)
            and not check_claim(value) and value["subject"] == run
            and "policy" in roles and "optimizer" not in roles)  # fmt: skip


def admitted(repo: Any, run: str, digest: str, input_digest: str | None = None) -> bool:
    """A counting record for policy *digest* allows *run* and none denies it.

    Order-free (holds are kept sorted by id and ``at`` is self-claimed, so neither
    can say which record is newer): with *input_digest*, only records naming it
    are considered, so an allow over older records does not admit the current
    input; without it, any counting deny for the policy refuses (deny wins).
    """
    found = [
        r["claim"]
        for r in rows(repo, run)
        if r["counts"]
        and r["claim"]["policy"]["digest"] == digest
        and (input_digest is None or r["claim"]["input_digest"] == input_digest)
    ]
    return bool(found) and all(c["decision"] == "allow" for c in found)


__all__ = ["CONVENTION", "admitted", "check_claim", "claim", "counts", "hold_target", "record",
           "rows", "signer_roles"]  # fmt: skip
