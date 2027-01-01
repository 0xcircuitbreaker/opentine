"""X15: ``TrustPolicyAdmission`` -- admit pushes by policy and emit a SLSA VSA.

A push lands as a ref update. Before it is admitted, ``check(identity,
operation, facts)`` decides it: it returns the verified levels (a list of
strings) to admit, or raises :class:`PermissionError` to refuse (403).
``admit`` returns the admitted ``update_ref``'s statement as a callable, which the
server calls once the ref has really moved (:mod:`opentine.remote._admission`):
a refused, conflicting or failed move leaves no VSA. Each statement is an
in-toto Statement v1 whose predicate is a SLSA Verification Summary Attestation
(``verification_summary/v1``) naming the pushed object, the policy and the
verifier. With ``private_key`` the statement is wrapped in a DSSE envelope
(:func:`opentine.intoto.sign_statement`).

A check may instead return ``(levels, policy)`` where *policy* is the deciding
named policy's ``{"uri", "digest"}`` (:mod:`opentine.remote._admission_policy`);
the VSA then records that policy.

Statements go to ``sink(tenant, document)``; the most recent ``keep`` also stay on
``recent`` (a bounded deque) for inspection and tests.
"""

from __future__ import annotations

import hashlib
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from opentine._canon_json import compact_sorted_ascii
from opentine._utc import rfc3339_utc
from opentine.remote._admission import Receipt
from opentine.remote.interfaces import AdmissionPolicy, Identity

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
VSA_TYPE = "https://slsa.dev/verification_summary/v1"
DEFAULT_VERIFIER = "https://opentine.dev/serve/trust-policy-admission"

Check = Callable[[Identity, str, dict[str, Any]], list[str]]


def admitted_levels(identity: Identity, operation: str, facts: dict[str, Any]) -> list[str]:
    """The default check: every earlier gate (auth, roles, quota) already passed."""
    return ["OPENTINE_ADMITTED"]


def build_vsa(
    tenant: str,
    ref: str,
    oid: str,
    levels: list[str],
    *,
    verifier: str = DEFAULT_VERIFIER,
    policy_uri: str = "opentine:admission/default",
    time_verified: str | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    digest = oid.rsplit(":", 1)[-1]
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": oid, "digest": {"sha256": digest}}],
        "predicateType": VSA_TYPE,
        "predicate": {
            "verifier": {"id": verifier},
            "timeVerified": time_verified or rfc3339_utc(),
            "resourceUri": f"tine://{tenant}/{ref}",
            "policy": dict(policy) if policy else {"uri": policy_uri},
            "inputAttestations": [],
            "verificationResult": "PASSED",
            "verifiedLevels": sorted({str(level) for level in levels}),
        },
    }


def directory_sink(root: str | Path) -> Callable[[str, dict[str, Any]], None]:
    """Write each statement to ``root/<tenant>/<sha256 of its JSON>.json``."""
    base = Path(root)

    def write(tenant: str, document: dict[str, Any]) -> None:
        body = compact_sorted_ascii(document)
        target = base / tenant
        target.mkdir(parents=True, exist_ok=True)
        (target / f"{hashlib.sha256(body).hexdigest()}.json").write_bytes(body)

    return write


class TrustPolicyAdmission:
    def __init__(
        self,
        check: Check = admitted_levels,
        *,
        sink: Callable[[str, dict[str, Any]], None] | None = None,
        private_key: Any = None,
        policy_uri: str = "opentine:admission/default",
        verifier: str = DEFAULT_VERIFIER,
        inner: AdmissionPolicy | None = None,
        keep: int = 256,
    ):
        self.check, self.sink, self.private_key = check, sink, private_key
        self.policy_uri, self.verifier, self.inner = policy_uri, verifier, inner
        self.recent: deque[dict[str, Any]] = deque(maxlen=max(1, keep))

    def capabilities(self) -> dict[str, Any]:
        """The ``vsa`` entry of ``GET /v1/capabilities``: the key a gate pins, policy names."""
        caps: dict[str, Any] = {"predicate_type": VSA_TYPE, "verifier": self.verifier, "keys": []}
        if self.private_key is not None:
            from opentine._signing_keys import load_ed25519_private
            from opentine._webhook_sig import b64url, key_id

            raw = load_ed25519_private(self.private_key).public_key().public_bytes_raw()
            caps["keys"] = [{"kid": key_id(raw), "alg": "ed25519", "public_key": b64url(raw)}]
        policies = getattr(self.check, "policies", ())
        caps["policies"] = [f"opentine:trust-policy/{policy.name}" for policy in policies]
        return caps

    def admit(self, identity: Identity, operation: str, facts: dict[str, Any]) -> Receipt:
        """Decide, and return what writes the VSA once the move has committed."""
        inner = None
        if self.inner is not None:
            inner = self.inner.admit(identity, operation, facts)
        levels: Any = self.check(identity, operation, facts)
        policy = None  # a named check returns (levels, {"uri", "digest"}) of the deciding policy
        if isinstance(levels, tuple) and len(levels) == 2:
            levels, policy = levels
        if not isinstance(levels, list):
            raise PermissionError("trust policy refused the push")
        if operation != "update_ref":
            return None
        tenant = str(facts.get("tenant") or identity.tenant)
        statement = build_vsa(
            tenant,
            str(facts.get("name", "")),
            str(facts.get("new", "")),
            levels,
            verifier=self.verifier,
            policy_uri=self.policy_uri,
            policy=policy,
        )
        document: dict[str, Any] = statement
        if self.private_key is not None:
            from opentine.intoto import sign_statement

            document = sign_statement(statement, self.private_key)

        def record() -> None:
            if callable(inner):
                inner()
            self.recent.append(document)
            if self.sink is not None:
                self.sink(tenant, document)

        return record
