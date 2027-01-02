"""Merge gates: signed VSAs, eval verdicts and human approvals (0.47, SPEC 4.19).

A gate policy (``opentine-merge-gates/1``, kept in the merge queue record) says
what a candidate run needs before it may land::

    {"format": "opentine-merge-gates/1",
     "vsa": {"key": "<b64url Ed25519>", "keys"?: [...], "levels": [...], "policy": "",
             "resource": ""} | null,
     "evals": {"min": N, "signers": ["sha256:<fingerprint>", ...]} | null,
     "approvals": {"required": N, "keys": ["<hex Ed25519>", ...]} | null}

Evidence is ``{"vsa": [DSSE envelopes], "evals": [verdicts], "approvals":
[merge-approval records]}``. :func:`evaluate` checks each piece offline:

* **vsa** -- at least one envelope classifies ``valid`` for the candidate run
  under the pinned server key, or under any further key in ``keys`` (a rotated
  signer) (:func:`opentine._vsa_verify.classify`).
* **evals** -- every verdict about the candidate verifies, none failed, at
  least ``min`` passed, each signed by a listed signer when ``signers`` is set
  (an empty list trusts no signer, so removing the last key never widens it).
  Verdicts for one eval, dataset, item content and scorer count once, however
  often they were signed.
* **approvals** -- at least ``required`` distinct listed keys signed an
  ``approve`` for this run and target; one ``reject`` from a listed key blocks.

A key this machine withdrew (``tine key revoke``, or outside its window) admits
nothing: its VSA, passing verdict or approval does not count. Nor does a key that the
trust bundle of the landing repository revokes, when its owner is pinned. A failed
verdict or ``reject`` by such a key still blocks.

Every piece that counted is named in the result's ``gates`` as ``{gate,
digest}`` (sha256 over JCS of the evidence), which the merge attestation signs.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import TYPE_CHECKING, Any

from opentine.kernel import canonical_json

if TYPE_CHECKING:
    from opentine._key_lifecycle_verify import Windows

FORMAT = "opentine-merge-gates/1"
_RULES = ("vsa", "evals", "approvals")


class GateError(ValueError):
    """A malformed gate policy."""


def digest(item: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(item)).hexdigest()


def _withdrawn(held: Windows, public: bytes, claimed: Any) -> bool:
    """Whether the key is revoked here, or *claimed* is outside its window."""
    from opentine._key_lifecycle_verify import refused
    from opentine._signing_pins import key_fingerprint

    return refused(held.judge(key_fingerprint(public), claimed=claimed)) is not None


def _verified_at(envelope: dict[str, Any]) -> Any:
    """The time a VSA that classified ``valid`` states for itself."""
    statement = json.loads(base64.b64decode(envelope["payload"]))
    return statement["predicate"].get("timeVerified")


def _left_out(**counts: int) -> str:
    """What did not count and why, for a refusal: `` (2 repeated, 1 by a withdrawn key)``."""
    said = ", ".join(f"{n} {why.replace('_', ' ')}" for why, n in counts.items() if n)
    return f" ({said})" if said else ""


def check_policy(policy: Any) -> dict[str, Any]:
    if not isinstance(policy, dict) or policy.get("format") != FORMAT:
        raise GateError(f"a gate policy is an {FORMAT} object")
    if set(policy) - {"format", "vsa", "evals", "approvals"}:
        raise GateError("unknown gate policy field")
    vsa, evals, approvals = (policy.get(k) for k in ("vsa", "evals", "approvals"))
    if vsa is not None and (not isinstance(vsa, dict) or not isinstance(vsa.get("key"), str)):
        raise GateError("gates.vsa needs a pinned key")
    extra = (vsa or {}).get("keys", [])
    if not isinstance(extra, list) or not all(isinstance(k, str) for k in extra):
        raise GateError("gates.vsa.keys lists further pinned keys")
    for name, value, count in (("evals", evals, "min"), ("approvals", approvals, "required")):
        if value is None:
            continue
        number = value.get(count) if isinstance(value, dict) else None
        if not isinstance(number, int) or isinstance(number, bool) or number < 1:
            raise GateError(f"gates.{name}.{count} must be a positive count")
    if approvals is not None and not approvals.get("keys"):
        raise GateError("gates.approvals needs the approvers' keys")
    return policy


def _held(store: Any) -> Windows:
    """This machine's key windows, and the revocations of the trust bundle at *store*."""
    from dataclasses import replace

    from opentine._key_lifecycle_verify import windows
    from opentine._key_roles_pin import revocations

    held = windows()
    return replace(held, tables=(*held.tables, revocations(store)))


def unreadable(policy: dict[str, Any], store: Any) -> str | None:
    """Why no gate of *policy* can pass at *store*: the pinned owner's bundle does not open."""
    from opentine._key_roles import KeyRoleError
    from opentine._key_roles_pin import revocations

    try:
        revocations(store if any(policy.get(name) for name in _RULES) else None)
    except KeyRoleError as exc:
        return (f"{exc}. Put the owner's current bundle at .tine/trust-bundle.note, or name it "
                "in OPENTINE_TRUST_BUNDLE")  # fmt: skip
    return None


def _vsa(
    rule: dict[str, Any], rows: list[Any], run: str, held: Windows
) -> tuple[list[str], list[str]]:
    from opentine._vsa_verify import classify

    pinned = [rule["key"], *rule.get("keys", [])]  # any pinned key: a rotated signer counts
    seen = []
    for envelope in rows:
        for key in pinned:
            raw = base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))
            kind = classify(envelope, raw, run, levels=rule.get("levels") or (),
                            policy=rule.get("policy") or "",
                            resource=rule.get("resource") or "")  # fmt: skip
            if kind == "valid" and _withdrawn(held, raw, _verified_at(envelope)):
                kind = "withdrawn-key"
            if kind == "valid":
                return [digest(envelope)], []
        seen.append(kind)
    return [], [f"vsa: no valid VSA for {run} ({', '.join(seen) or 'none given'})"]


def _evals(
    rule: dict[str, Any], rows: list[Any], run: str, held: Windows
) -> tuple[list[str], list[str]]:
    from opentine._eval_verdict import EvalVerdictError, verify

    signers, failures = rule.get("signers"), []  # [] trusts no signer
    passed: dict[tuple[str, ...], str] = {}  # what was judged -> the verdict that counts
    repeats, gone = 0, 0
    for verdict in rows:
        try:
            found = verify(verdict)
        except EvalVerdictError as exc:
            failures.append(f"eval: {exc}")
            continue
        if found["run"] != run or (signers is not None and found["signer"] not in signers):
            continue
        if not found["passed"]:
            failures.append(f"eval: item {found['item']} failed")
            continue
        block = verdict["signature"]
        when = block.get("signed_at") or verdict["created_at"]
        if _withdrawn(held, bytes.fromhex(block["public_key"]), when):
            gone += 1
            continue
        judged = tuple(verdict[k] for k in ("eval", "dataset", "item_digest", "scorer"))
        repeats += judged in passed
        passed.setdefault(judged, digest(verdict))
    if len(passed) < rule["min"]:
        also = _left_out(repeated=repeats, by_a_withdrawn_key=gone)
        failures.append(f"eval: {len(passed)} passing verdicts, {rule['min']} required{also}")
    return (list(passed.values()), []) if not failures else ([], failures)


def _approvals(
    rule: dict[str, Any], rows: list[Any], run: str, target: str, held: Windows
) -> tuple[list[str], list[str]]:
    from opentine._merge_record import check_approval
    from opentine._signed_record import RecordError

    keys, approvers, used, failures = set(rule["keys"]), set(), [], []
    gone = set()
    for record in rows:
        block = record.get("signature") if isinstance(record, dict) else None
        block = block if isinstance(block, dict) else {}
        key = block.get("public_key")
        if not isinstance(key, str) or key not in keys:
            continue
        try:
            found = check_approval(record, public_key=bytes.fromhex(key))
        except (RecordError, ValueError) as exc:
            failures.append(f"approval: {exc}")
            continue
        if found["run"] != run or found["target"] != target:
            continue
        if found["decision"] == "reject":
            failures.append(f"approval: rejected by {found['approver']}")
        elif _withdrawn(held, bytes.fromhex(key), block.get("signed_at") or record["approved_at"]):
            gone.add(key)
        elif key not in approvers:
            approvers.add(key)
            used.append(digest(record))
    if len(approvers) < rule["required"]:
        also = _left_out(by_a_withdrawn_key=len(gone))
        failures.append(f"approval: {len(approvers)} approvals, {rule['required']} required{also}")
    return (used, []) if not failures else ([], failures)


def evaluate(
    policy: Any, evidence: Any, run: str, target: str, store: Any = None
) -> dict[str, Any]:
    """``{"ok", "gates": [{gate, digest}], "failures": [text]}`` for *run* onto *target*.

    *store* is the landing repository's ``.tine`` directory. A pinned owner whose bundle
    there does not open fails every gate: which keys it revokes is unknown.
    """
    from opentine._key_roles import KeyRoleError

    policy = check_policy(policy)
    try:
        held = _held(store if any(policy.get(name) for name in _RULES) else None)
    except KeyRoleError as exc:
        return {"ok": False, "gates": [], "failures": [str(exc)]}
    evidence = evidence if isinstance(evidence, dict) else {}
    gates: list[dict[str, str]] = []
    failures: list[str] = []
    checks = (("vsa", lambda r, rows: _vsa(r, rows, run, held)),
              ("evals", lambda r, rows: _evals(r, rows, run, held)),
              ("approvals", lambda r, rows: _approvals(r, rows, run, target, held)))  # fmt: skip
    names = {"vsa": "vsa", "evals": "eval", "approvals": "approval"}
    for name, check in checks:
        rule = policy.get(name)
        if rule is None:
            continue
        rows = evidence.get(name)
        used, failed = check(rule, rows if isinstance(rows, list) else [])
        gates += [{"gate": names[name], "digest": d} for d in used]
        failures += failed
    return {"ok": not failures, "gates": gates if not failures else [], "failures": failures}


__all__ = ["FORMAT", "GateError", "check_policy", "digest", "evaluate"]
