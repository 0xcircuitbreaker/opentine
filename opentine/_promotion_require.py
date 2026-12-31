"""The repository's promotion floor: ``.tine/promotion.toml`` ``[require]`` (RSI-3).

An opt-in, repository-wide minimum that every promotion meets, whichever
policy file or flags the promoter passes::

    [require]
    admission = ["promote"]          # policies that must have admitted the run
    min_n = 30                       # paired items, at least (signed gate)
    min_approvals = 1                # listed approvals, at least (signed gate)
    signed_evals = true              # a signed evaluation from a listed key
    eval_signers = ["sha256:<fingerprint>"]
    min_scores = { acc = 0.9 }       # a signed eval counts only at these scores

Under ``signed_evals`` any evaluation by a listed key counts, whatever its
scores, unless ``min_scores`` names the metrics it must report at or above.

A repository with no file has no floor (backward compatible). A dangling
symlink in its place is not "no file". A file that
cannot be read, or that names an unknown key, ``0``, a negative number,
``false`` or a non-integer, refuses every promotion: a floor never fails open.

Flags and a ``--policy`` file only ever add to the floor: ``--require-admission``
policies join ``admission``, and the gate uses the larger of the policy's and
the floor's ``min_n`` and ``min_approvals``. A ``promotions/<name>`` move
(``tine promote --name``, ``Repo.promote``, MCP ``promote_run``) has no paired
evals or approvals, so a floor that sets ``min_n`` or ``min_approvals`` refuses
it (``promote.n-below-minimum`` / ``promote.missing-approver``); use the signed
gate (``--baseline``). No new codes: refusals reuse ``promote.not-admitted``,
``promote.untrusted-eval``, ``promote.n-below-minimum`` and
``promote.missing-approver``.
"""

from __future__ import annotations

import hashlib
import tomllib
from pathlib import Path
from typing import Any

FILE_NAME = "promotion.toml"
_COUNTS = ("min_n", "min_approvals")
_KEYS = frozenset({"admission", "signed_evals", "eval_signers", "min_scores", *_COUNTS})


def _refusal(code: str, detail: str) -> dict[str, str]:
    return {"code": code, "detail": detail}


def parse(data: bytes) -> dict[str, Any]:
    """The checked ``[require]`` table; ``ValueError`` for anything that could weaken it."""
    from opentine._key_roles import KeyRoleError, normalize_key

    try:
        document = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f".tine/{FILE_NAME} is not TOML: {exc}") from exc
    table = document.get("require")
    if set(document) != {"require"} or not isinstance(table, dict) or set(table) - _KEYS:
        raise ValueError(f".tine/{FILE_NAME} is one [require] table of {', '.join(sorted(_KEYS))}")
    out: dict[str, Any] = {"admission": [], "signed_evals": False, "eval_signers": []}
    for name in _COUNTS:
        if name in table:
            value = table[name]
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"promotion.require.{name} must be a positive integer")
            out[name] = value
    admission = table.get("admission", [])
    if not isinstance(admission, list) or not all(isinstance(s, str) and s for s in admission):
        raise ValueError("promotion.require.admission lists policies (names, ./files, sha256:)")
    out["admission"] = list(dict.fromkeys(admission))
    if "signed_evals" in table and table["signed_evals"] is not True:
        raise ValueError("promotion.require.signed_evals can only be true (omit it for none)")
    signers = table.get("eval_signers", [])
    if not isinstance(signers, list):
        raise ValueError("promotion.require.eval_signers lists sha256: key fingerprints")
    try:
        out["eval_signers"] = sorted({normalize_key(s) for s in signers})
    except (KeyRoleError, TypeError) as exc:
        raise ValueError(f"promotion.require.eval_signers: {exc}") from exc
    out["signed_evals"] = "signed_evals" in table
    out["min_scores"] = _min_scores(table.get("min_scores", {}))
    if out["min_scores"] and not out["signed_evals"]:
        raise ValueError("promotion.require.min_scores needs signed_evals: whose scores count")
    if out["signed_evals"] and not out["eval_signers"]:
        raise ValueError("promotion.require.signed_evals needs eval_signers: whose evals count")
    out["sha256"] = hashlib.sha256(data).hexdigest()
    return out


def _min_scores(value: Any) -> dict[str, float]:
    ok = isinstance(value, dict) and all(
        isinstance(v, (int, float)) and not isinstance(v, bool) and v == v for v in value.values()
    )
    if not ok:
        raise ValueError("promotion.require.min_scores maps metric names to numbers")
    return {str(k): float(v) for k, v in value.items()}


def _meets(claim: dict[str, Any], minimum: dict[str, float]) -> bool:
    scores = claim.get("scores")
    if not isinstance(scores, dict):
        return not minimum
    for name, low in minimum.items():
        value = scores.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not value >= low:
            return False
    return True


def load(tine_dir: Path | None) -> dict[str, Any] | None:
    """The floor of the repository whose ``.tine`` folder is *tine_dir*, or ``None``."""
    if tine_dir is None:
        return None
    path = Path(tine_dir) / FILE_NAME
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        if path.is_symlink():  # a dangling link is not "no floor": fail closed
            raise ValueError(f".tine/{FILE_NAME} is a dangling symlink") from None
        return None
    return parse(data)


def floor(policy: dict[str, Any], require: dict[str, Any] | None) -> dict[str, Any]:
    """*policy* raised to the floor: a policy file can tighten it, never loosen it."""
    if require is None:
        return policy
    out = dict(policy)
    for name in _COUNTS:
        out[name] = max(int(policy[name]), require.get(name, 1))
    return out


def admission_specs(flags: list[str], require: dict[str, Any] | None) -> list[str]:
    """The floor's admission policies, then the flags' (a flag only adds)."""
    return list(dict.fromkeys([*(require or {}).get("admission", []), *flags]))


def gate_refusals(policy: dict[str, Any], require: dict[str, Any] | None) -> list[dict]:
    """The signed gate's eval signers must all be listed by the floor."""
    if not (require and require["signed_evals"]):
        return []
    extra = sorted(set(policy["eval_signers"]) - set(require["eval_signers"]))
    if not extra:
        return []
    why = f"the policy trusts eval signers the repository does not: {extra}"
    return [_refusal("promote.untrusted-eval", why)]


def signed_evals(
    repo: Any, run_id: str, signers: list[str], minimum: dict[str, float] | None = None
) -> list[str]:
    """Evaluations of *run_id* signed by a listed key, at or above *minimum* scores."""
    from opentine._key_lifecycle_verify import withdrawn
    from opentine._key_roles import KeyRoleError, normalize_key

    found = []
    for oid in repo.attestations_for(run_id):
        payload = repo.get(oid).payload()
        claim = payload.get("claim") if isinstance(payload, dict) else None
        block = payload.get("signature") if isinstance(payload, dict) else None
        if not (isinstance(claim, dict) and claim.get("kind") == "evaluation"):
            continue
        if not _meets(claim, minimum or {}):
            continue
        if not isinstance(block, dict):
            continue
        try:
            key = normalize_key(block.get("public_key"))
        except KeyRoleError:
            continue
        if withdrawn(key, block.get("signed_at")):
            continue
        if key in signers and repo.verify_attestation(oid, trust_embedded=True).ok:
            found.append(oid)
    return found


def _raise(refused: list[dict[str, str]]) -> None:
    if refused:
        raise ValueError("; ".join(f"{row['code']}: {row['detail']}" for row in refused))


def ref_check(repo: Any, run_id: str, *, promoting: bool = False) -> dict[str, Any]:
    """Refuse a ``promotions/*`` move below the floor; else the evidence it used.

    An experimental run (:mod:`opentine._experimental`) is refused under a floor and, floor
    or not, when *promoting*: a clone, a bundle or an archive copies a ref as it is.
    """
    from opentine import _experimental

    require = load(repo.path)
    evidence: dict[str, Any] = {"policy_sha256": None, "admission": [], "signed_evals": []}
    if require is None and not promoting:
        return evidence
    trusted = set(require["eval_signers"]) if require and require["signed_evals"] else None
    out = _experimental.refusals(repo, run_id, trusted)
    if require is None:
        _raise(out)
        return evidence
    if "min_n" in require:
        why = f"a ref move has no paired evals; min_n={require['min_n']} (use --baseline)"
        out.append(_refusal("promote.n-below-minimum", why))
    if "min_approvals" in require:
        why = f"a ref move has no approvals; min_approvals={require['min_approvals']}"
        out.append(_refusal("promote.missing-approver", why + " (use --baseline)"))
    from opentine.promotion.admission import refusals

    out += refusals(repo.path.parent, run_id, require["admission"])
    signers, low = require["eval_signers"], require["min_scores"]
    signed = signed_evals(repo, run_id, signers, low) if require["signed_evals"] else []
    if require["signed_evals"] and not signed:
        why = f"no evaluation of {run_id} is signed by a listed eval signer"
        why += f" at min_scores {low}" if low else ""
        out.append(_refusal("promote.untrusted-eval", why))
    _raise(out)
    return {"policy_sha256": require["sha256"], "admission": require["admission"],
            "signed_evals": signed}  # fmt: skip


__all__ = ["FILE_NAME", "admission_specs", "floor", "gate_refusals", "load", "parse",
           "ref_check", "signed_evals"]  # fmt: skip
