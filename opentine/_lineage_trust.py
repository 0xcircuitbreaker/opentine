"""Who may sign the evals that justify a lineage variant (0.58).

``tine lineage check`` proves who signed each verdict; this module says whether
that signer is *trusted*. The trust comes from the 0.57 key separation: the
repository's ``scorer`` key role (:mod:`opentine._key_roles`, read through
:func:`opentine.promotion.pins.roles`: from 0.59 only from an owner-signed trust
bundle, so an unsigned ``.tine/key-roles.toml`` alone leaves signers unpinned) and, when given, the
promotion policy's ``eval_signers`` pin (:func:`opentine.promotion.checks.load_policy`).
When both are present a signer must be in both. A key in the ``optimizer`` role
is never trusted, so a loop cannot sign its own evals and record them.

A promotion decision a variant cites is held to the same separation: one signed by an
``optimizer`` key is refused with ``lineage.signer-untrusted``. Whether its signer
holds a pinned ``policy`` or ``verdict`` role is reported as ``decisions``
(``"pinned"``/``"unpinned"``), since any key may otherwise sign one.

The trust is a plain ``{"eval_signers": [...], "optimizer": [...],
"decision_signers": [...]}`` mapping (the last optional), so the TS port and the
shared fixture carry it as data. With neither source the
check reports ``signers: "unpinned"`` (a warning, not a pass claim on who
signed); with one it reports ``"pinned"`` and refuses an untrusted verdict
signer with ``lineage.signer-untrusted``.
"""

from __future__ import annotations

from pathlib import Path

UNPINNED_WARNING = ("eval signers are unpinned: no pinned (owner-signed) scorer key role or "
                    "promotion policy eval_signers, so a verdict's signer is proven, "
                    "not trusted")  # fmt: skip
DECISION_WARNING = ("a cited promotion decision is signed by a key without a pinned policy or "
                    "verdict role, so its signer is proven, not trusted")  # fmt: skip


def load_trust(repo_path: Path | None, promotion_policy: Path | None = None) -> dict | None:
    """The trust mapping for a repository, or ``None`` when signers are unpinned."""
    from opentine.promotion.checks import load_policy
    from opentine.promotion.pins import roles

    held = roles(repo_path) or {}
    scorer = set(held.get("scorer", []))
    pinned = set(load_policy(promotion_policy)["eval_signers"]) if promotion_policy else set()
    if not scorer and not pinned:
        return None
    allowed = scorer & pinned if scorer and pinned else scorer | pinned
    deciders = {*held.get("policy", []), *held.get("verdict", [])}
    return {"eval_signers": sorted(allowed), "optimizer": sorted(held.get("optimizer", [])),
            "decision_signers": sorted(deciders)}  # fmt: skip


def status(trust: dict | None) -> str:
    return "unpinned" if trust is None else "pinned"


def untrusted(signers: set[str], trust: dict | None) -> str | None:
    """Why some verdict signer is not trusted, or ``None``."""
    if trust is None:
        return None
    allowed, optimizer = set(trust["eval_signers"]), set(trust["optimizer"])
    bad = sorted(s for s in signers if s not in allowed or s in optimizer)
    if not bad:
        return None
    return (f"verdicts signed by {', '.join(bad)}: not an allowed eval-signer key, "
            "or an optimizer key")  # fmt: skip


def untrusted_decision(signer: str, trust: dict | None) -> str | None:
    """Why the signer of a cited promotion decision is refused, or ``None``."""
    if trust is None or signer not in trust["optimizer"]:
        return None
    return f"the promotion decision is signed by {signer}: an optimizer key"


def decision_status(signers: set[str], trust: dict | None) -> str:
    """``pinned`` when every decision signer holds a pinned ``policy`` or ``verdict`` role."""
    allowed = set(trust.get("decision_signers", ())) if trust is not None else set()
    return "pinned" if signers <= allowed else "unpinned"


__all__ = ["DECISION_WARNING", "UNPINNED_WARNING", "decision_status", "load_trust",
           "status", "untrusted", "untrusted_decision"]  # fmt: skip
