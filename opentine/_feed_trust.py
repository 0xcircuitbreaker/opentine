"""Which verdicts and which witnesses count, per subscriber (0.99, owner decision D17).

Joining is open: anyone may publish a feed or run a witness. What *counts* is
each subscriber's own trust list, and that list is the subscriber's
owner-pinned trust bundle (:mod:`opentine._key_roles_pin`), never the feed:

* a verdict counts only when its attestation verifies, its ``signer`` is the
  key that signed it, and that key is a pinned ``verdict`` or ``scorer`` key
  that the bundle does not also name ``optimizer``;
* a witness counts only when the key behind its ``cosignature/v1`` verifier
  key is a pinned ``auditor`` key that is not also an optimizer key, and only
  when its cosignature verifies on exactly this checkpoint;
* each witness counts once: a key cosigning under two names, or a name
  cosigning with two keys, is one witness.

With no pinned bundle nothing counts (fail closed): verdicts stay
``pending`` and the reason says why.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine.repository import _tlog, _tlog_cosign

VERDICT_ROLES = ("verdict", "scorer")
WITNESS_ROLE = "auditor"


def verdict_keys(store: Path | None) -> tuple[set[str], str]:
    from opentine._key_roles_pin import granting

    keys: set[str] = set()
    why = ""
    for role in VERDICT_ROLES:
        found, reason = granting(store, role)
        keys |= found
        why = why or reason
    return keys, ("the signer is not a pinned verdict or scorer key" if keys else why)


def check_verdict(payload: dict[str, Any], keys: set[str], why: str) -> tuple[str, str, str]:
    """``(status, code, detail)``: ``trusted``, ``rejected`` or ``pending``."""
    from opentine._signing_pins import used_key_fingerprint
    from opentine.attest_signing import verify_attestation

    result = verify_attestation(payload, trust_embedded=True)
    if not result.ok or result.algorithm != "ed25519":
        return "rejected", "verdict.forged", f"the signature does not verify ({result.state})"
    signer = payload.get("signer")
    if used_key_fingerprint(payload.get("signature")) != signer:
        return "rejected", "verdict.signer-unbound", "the signer is not the key that signed"
    if not keys:
        return "pending", "verdict.unpinned", why
    if signer not in keys:
        return "rejected", "verdict.signer-untrusted", why
    return "trusted", "", ""


def _roles(store: Path | None) -> tuple[dict[str, list[str]] | None, str]:
    from opentine._key_roles import KeyRoleError
    from opentine._key_roles_pin import resolve

    try:
        found = resolve(store)
    except KeyRoleError as exc:
        return None, f"key-role policy: {exc}"
    if found["status"] != "pinned":
        return None, "the auditor role is unpinned (no owner-signed trust bundle)"
    return found["roles"] or {}, ""


def witnesses(store: Path | None, vkeys: list[str]) -> tuple[list[dict[str, Any]], list[dict]]:
    """``(accepted, refused)`` witness verifier keys under the subscriber's trust list."""
    from opentine._key_roles import OPTIMIZER
    from opentine._signing_pins import key_fingerprint

    roles, why = _roles(store)
    accepted: list[dict[str, Any]] = []
    refused: list[dict[str, Any]] = []
    for vkey in dict.fromkeys(vkeys):
        try:
            name, public = _tlog_cosign.parse_witness_vkey(vkey)
        except _tlog.LogError as exc:
            refused.append({"witness": vkey, "code": "witness.malformed", "detail": str(exc)})
            continue
        fingerprint = key_fingerprint(public)
        row = {"witness": name, "fingerprint": fingerprint}
        if roles is None:
            refused.append({**row, "code": "witness.unpinned", "detail": why})
        elif fingerprint in roles.get(OPTIMIZER, []):
            refused.append({**row, "code": "witness.optimizer",
                            "detail": "an optimizer key never witnesses"})  # fmt: skip
        elif fingerprint not in roles.get(WITNESS_ROLE, []):
            refused.append({**row, "code": "witness.unpinned",
                            "detail": "the key is not a pinned auditor key"})  # fmt: skip
        else:
            accepted.append({**row, "vkey": vkey})
    return accepted, refused


def count(note: bytes, accepted: list[dict[str, Any]]) -> tuple[list[str], list[dict]]:
    """``(counted witness names, duplicates)``: each name and each key counts once."""
    names: set[str] = set()
    keys: set[str] = set()
    counted: list[str] = []
    duplicates: list[dict[str, Any]] = []
    for row in sorted(accepted, key=lambda r: (r["witness"], r["fingerprint"])):
        if not _tlog_cosign.cosigners(note, [row["vkey"]]):
            continue
        if row["witness"] in names or row["fingerprint"] in keys:
            duplicates.append({"witness": row["witness"], "fingerprint": row["fingerprint"],
                               "code": "witness.duplicate",
                               "detail": "this witness already counted"})  # fmt: skip
            continue
        names.add(row["witness"])
        keys.add(row["fingerprint"])
        counted.append(row["witness"])
    return counted, duplicates


__all__ = ["VERDICT_ROLES", "WITNESS_ROLE", "check_verdict", "count", "verdict_keys", "witnesses"]
