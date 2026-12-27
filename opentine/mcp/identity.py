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
import re
import unicodedata
from typing import Any, NoReturn

from opentine.mcp.errors import Refused

#: Environment variable an operator sets to name the server's identity.
IDENTITY_ENV = "OPENTINE_MCP_IDENTITY"
DEFAULT_IDENTITY = "opentine-mcp"
MAX_IDENTITY_CHARS = 256
#: Claim kinds that grant or record a release decision: operator-only.
REFUSED_CLAIM_KINDS = frozenset({"approval", "promotion", "admission"})
CLAIM_REFUSED = "mcp.claim-refused"
#: Stems that mark a gate claim, so near-synonyms ("approve", "promoted",
#: "opentine.merge-approval") are refused along with the exact kinds.
_GATE_STEMS = ("approv", "promot", "admit", "admission")
#: Fields whose value names the claim type: ``kind`` and the record conventions.
_TYPE_FIELDS = ("kind", "convention", "type")
_PLAIN = re.compile(r"[a-z0-9._/ -]*")


def server_identity(configured: str | None = None) -> str:
    """The configured identity: *configured*, else the environment, else the default."""
    value = configured if configured is not None else os.environ.get(IDENTITY_ENV, "")
    value = value.strip() or DEFAULT_IDENTITY
    if len(value) > MAX_IDENTITY_CHARS or not value.isprintable():
        raise ValueError(f"MCP identity must be 1 to {MAX_IDENTITY_CHARS} printable characters")
    return value


def _skeleton(value: str) -> str:
    """NFKC-normalised, casefolded *value* with invisible format characters removed."""
    folded = unicodedata.normalize("NFKC", value).casefold()
    folded = "".join(ch for ch in folded if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFKC", folded).strip()


def _refuse(why: str) -> NoReturn:
    raise Refused(f"{CLAIM_REFUSED}: {why}", CLAIM_REFUSED)


def _check_keys(claim: dict[Any, Any]) -> None:
    """Refuse a key that reads as another one where the claim is shown.

    Output drops hidden characters from keys (``safety.visible``), so
    ``kind<zero-width space>`` would be stored under a name no gate reads and
    shown as ``kind``. That holds at every depth; at the top, where the type
    fields are, a key must not be a look-alike of one either.
    """
    from opentine.mcp.safety import visible_text

    todo: list[Any] = [claim]
    while todo:
        node = todo.pop()
        if isinstance(node, dict):
            if any(not isinstance(key, str) or visible_text(key) != key for key in node):
                _refuse("a claim key holds a character that is not shown")
        todo += node.values() if isinstance(node, dict) else node if isinstance(node, list) else ()
    for key in claim:
        skeleton = _skeleton(key)
        if key not in _TYPE_FIELDS and (skeleton in _TYPE_FIELDS or not skeleton.isascii()):
            _refuse("a top-level claim key must be ASCII and not another spelling of "
                    + ", ".join(_TYPE_FIELDS))  # fmt: skip


def refuse_gate_claims(claim: Any) -> None:
    """Refuse approval, promotion and admission claims (code ``mcp.claim-refused``).

    The type fields are compared on a normalised skeleton; a value that is not
    text, or still holds anything but plain ASCII after normalisation, is refused
    too, since a confusable letter could make it read as a gate claim.
    """
    if not isinstance(claim, dict):
        return
    _check_keys(claim)
    for field in _TYPE_FIELDS:
        if field not in claim:
            continue
        value = claim[field]
        if not isinstance(value, str):
            _refuse(f"claim {field} must be text over MCP")
        skeleton = _skeleton(value)
        if _PLAIN.fullmatch(skeleton) is None:
            _refuse(f"claim {field} must be plain ASCII "
                    "(letters, digits, '.', '_', '/', '-', space) over MCP")  # fmt: skip
        if skeleton in REFUSED_CLAIM_KINDS or any(stem in skeleton for stem in _GATE_STEMS):
            _refuse(f"{skeleton} claims are operator-only and cannot be written over MCP")


__all__ = [
    "CLAIM_REFUSED",
    "DEFAULT_IDENTITY",
    "IDENTITY_ENV",
    "REFUSED_CLAIM_KINDS",
    "refuse_gate_claims",
    "server_identity",
]
