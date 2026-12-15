"""The identity an MCP server writes attestations under, and the claims it refuses.

An MCP client is a model reading untrusted run content. Letting it name the
signer of an attestation let it write ``{"kind": "approval"}`` as
``signer="release-manager"``, which every reader showed as that person's
approval. The server now stamps its own configured identity on every
attestation it writes, ignores any caller-supplied signer or evaluator, and
refuses the claim kinds that gate a release outright.
"""

from __future__ import annotations

import os
from typing import Any

#: Environment variable an operator sets to name the server's identity.
IDENTITY_ENV = "OPENTINE_MCP_IDENTITY"
DEFAULT_IDENTITY = "opentine-mcp"
MAX_IDENTITY_CHARS = 256
#: Claim kinds that grant or record a release decision: operator-only.
REFUSED_CLAIM_KINDS = frozenset({"approval", "promotion", "admission"})
CLAIM_REFUSED = "mcp.claim-refused"


def server_identity(configured: str | None = None) -> str:
    """The configured identity: *configured*, else the environment, else the default."""
    value = configured if configured is not None else os.environ.get(IDENTITY_ENV, "")
    value = value.strip() or DEFAULT_IDENTITY
    if len(value) > MAX_IDENTITY_CHARS or not value.isprintable():
        raise ValueError(f"MCP identity must be 1 to {MAX_IDENTITY_CHARS} printable characters")
    return value


def refuse_gate_claims(claim: Any) -> None:
    """Refuse approval, promotion and admission claims (code ``mcp.claim-refused``)."""
    kind = claim.get("kind") if isinstance(claim, dict) else None
    if isinstance(kind, str) and kind.strip().casefold() in REFUSED_CLAIM_KINDS:
        raise ValueError(
            f"{CLAIM_REFUSED}: {kind.strip().casefold()} claims are operator-only "
            "and cannot be written over MCP"
        )


__all__ = [
    "CLAIM_REFUSED",
    "DEFAULT_IDENTITY",
    "IDENTITY_ENV",
    "REFUSED_CLAIM_KINDS",
    "refuse_gate_claims",
    "server_identity",
]
