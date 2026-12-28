"""Bounds on what an MCP client may write: overrides, claims and scores."""

from __future__ import annotations

import json
import math
from typing import Any

from opentine._usage_error import UsageError

#: Bound on an MCP-written evaluation score. Search ranks by score, and the
#: client writing it is a model reading untrusted run content.
MAX_MCP_SCORE = 1e6
#: The bound ``tine fork --policy`` puts on a policy file, for every fork override.
MAX_MCP_OVERRIDE_BYTES = 1024 * 1024
MAX_MCP_MODEL_CHARS = 256
#: Bounds on what a model may attach to a run: every attestation is stored,
#: pushed and fetched with the run for good.
MAX_MCP_CLAIM_BYTES = 64 * 1024
#: The signer is the server's own identity, bounded in ``opentine.mcp.identity``.


def _bounded_claim(claim: Any) -> None:
    try:
        size = len(json.dumps(claim, sort_keys=True, separators=(",", ":")).encode())
    except (RecursionError, TypeError, ValueError) as exc:
        raise UsageError("claim must be a JSON object") from exc
    if not isinstance(claim, dict) or size > MAX_MCP_CLAIM_BYTES:
        raise UsageError(f"claim must be a JSON object of at most {MAX_MCP_CLAIM_BYTES} bytes")


def _bounded_overrides(model: Any, prompt: Any, policy: Any) -> None:
    """The CLI's bounds on a fork's overrides: an MCP client is a model, and unbounded."""
    if model is not None and (not isinstance(model, str) or len(model) > MAX_MCP_MODEL_CHARS):
        raise UsageError(f"model must be a string of at most {MAX_MCP_MODEL_CHARS} characters")
    encoded = prompt.encode("utf-8", "replace") if isinstance(prompt, str) else None
    if prompt is not None and (encoded is None or len(encoded) > MAX_MCP_OVERRIDE_BYTES):
        raise UsageError(f"prompt must be text of at most {MAX_MCP_OVERRIDE_BYTES} bytes")
    if policy is not None:
        try:
            size = len(json.dumps(policy, ensure_ascii=False).encode("utf-8"))
        except (RecursionError, TypeError, ValueError) as exc:
            raise UsageError("policy must be a JSON object") from exc
        if size > MAX_MCP_OVERRIDE_BYTES:
            raise UsageError(f"policy must be at most {MAX_MCP_OVERRIDE_BYTES} bytes")


def _bounded_scores(claim: Any) -> None:
    """Refuse an evaluation claim whose scores are not finite numbers within +/-1e6.

    A model wrote it, unsigned; 1.7e308 once ranked a run first in search.
    """
    if not isinstance(claim, dict) or claim.get("kind") != "evaluation":
        return
    scores = claim.get("scores")
    if not isinstance(scores, dict) or any(
        abs(_finite_score(value)) > MAX_MCP_SCORE for value in scores.values()
    ):
        raise UsageError(f"evaluation scores must be finite and within +/-{MAX_MCP_SCORE:g}")


def _finite_score(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise UsageError("evaluation scores must be finite numbers")
    return float(value)
