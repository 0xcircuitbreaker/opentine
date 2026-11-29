"""Hub listing, report and delist records (0.99; docs/HUB.md).

The hub lists only what someone chose to list. Each record is an existing
``attestation`` (Ed25519) under one of three claim conventions, held for good
(``hub:``), so nothing a loop runs can delete the moderation history::

    {"convention": "opentine.hub.listing", "kind": "run" | "eval" | "verdict",
     "item": ID, "digest": "sha256:HEX", "title": TEXT, "tags": [TAG, ...],
     "visibility": "public"}
    {"convention": "opentine.hub.report", "listing": "sha256:HEX", "reason": TEXT}
    {"convention": "opentine.hub.delist", "listing": "sha256:HEX", "reason": TEXT}

A record is named by its digest, ``sha256`` of the canonical JSON of the whole
signed payload, so a feed carries it unchanged and every node names it alike.
A listing is signed by a key the owner-pinned trust bundle names ``publisher``
(never an optimizer key); a report by any key; a delist by a pinned
``moderator`` or by the listing's own signer. The signer field must name the
key that signed (:func:`opentine._signing_pins.used_key_fingerprint`).
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

LISTING, REPORT, DELIST = "opentine.hub.listing", "opentine.hub.report", "opentine.hub.delist"
CONVENTIONS = (LISTING, REPORT, DELIST)
PUBLISHER, MODERATOR = "publisher", "moderator"
KINDS = ("run", "eval", "verdict")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
ITEM = re.compile(r"[A-Za-z0-9][A-Za-z0-9:._-]{0,199}")
TAG = re.compile(r"[a-z0-9][a-z0-9._-]{0,39}")
MAX_TITLE, MAX_REASON, MAX_TAGS = 200, 500, 16
_KEYS = {LISTING: {"convention", "kind", "item", "digest", "title", "tags", "visibility"},
         REPORT: {"convention", "listing", "reason"},
         DELIST: {"convention", "listing", "reason"}}  # fmt: skip


class HubError(ValueError):
    """A hub command refused; ``code`` is its command-level reason."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _text(value: Any, limit: int) -> bool:
    return (isinstance(value, str) and 0 < len(value) <= limit and value == value.strip()
            and value.isprintable())  # fmt: skip


def well_formed(claim: Any) -> str | None:
    """Why *claim* is not a hub record claim, or ``None``."""
    if not isinstance(claim, dict) or claim.get("convention") not in _KEYS:
        return "not a hub record claim"
    if set(claim) != _KEYS[claim["convention"]]:
        return f"a {claim['convention']} claim has exactly {sorted(_KEYS[claim['convention']])}"
    if claim["convention"] != LISTING:
        ok = isinstance(claim["listing"], str) and DIGEST.fullmatch(claim["listing"])
        return None if ok and _text(claim["reason"], MAX_REASON) else "listing digest and reason"
    tags = claim["tags"]
    checks = (
        (claim["kind"] in KINDS, f"kind is one of {', '.join(KINDS)}"),
        (isinstance(claim["item"], str) and ITEM.fullmatch(claim["item"]), "item is an id"),
        (isinstance(claim["digest"], str) and DIGEST.fullmatch(claim["digest"]), "digest"),
        (claim["kind"] == "eval" or claim["item"].endswith(":" + claim["digest"]),
         "a run or verdict listing's digest is its item's"),
        (_text(claim["title"], MAX_TITLE), f"title is 1-{MAX_TITLE} printable characters"),
        (isinstance(tags, list) and len(tags) <= MAX_TAGS and tags == sorted(set(tags))
         and all(isinstance(t, str) and TAG.fullmatch(t) for t in tags),
         f"tags are at most {MAX_TAGS} sorted, distinct lower-case words"),
        (claim["visibility"] == "public", "visibility is public"),
    )  # fmt: skip
    return next((why for ok, why in checks if not ok), None)


def digest(payload: dict[str, Any]) -> str:
    """The record's name: ``sha256:`` of the canonical JSON of the signed payload."""
    from opentine.kernel import canonical_json

    return "sha256:" + hashlib.sha256(canonical_json(payload)).hexdigest()


def opened(payload: Any) -> tuple[dict[str, Any] | None, str]:
    """``(claim, signer)`` of a hub record whose signature verifies, else ``(None, why)``."""
    from opentine._signing_pins import used_key_fingerprint
    from opentine.attest_signing import verify_attestation

    claim = payload.get("claim") if isinstance(payload, dict) else None
    problem = well_formed(claim)
    if problem:
        return None, problem
    try:
        result = verify_attestation(payload, trust_embedded=True)
        used = used_key_fingerprint(payload.get("signature"))
    except (ValueError, TypeError, KeyError, AttributeError):
        return None, "the signature block is malformed"
    if not result.ok or result.algorithm != "ed25519":
        return None, f"signature {result.state}"
    if used != payload.get("signer"):
        return None, "the signer field does not name the key that signed"
    return claim, used


def signed_at(payload: dict[str, Any]) -> str:
    value = (payload.get("signature") or {}).get("signed_at")
    return value if isinstance(value, str) else ""


def _store(repo: Any) -> Path:
    return Path(repo.path)


def signer_of(key: Any) -> str:
    from opentine._signing_pins import key_fingerprint

    return key_fingerprint(key.public_key().public_bytes_raw())


def check_signer(repo: Any, who: str, role: str) -> None:
    """Refuse *who* unless the pinned trust bundle grants it *role* (never an optimizer)."""
    from opentine._key_roles_pin import granting

    keys, why = granting(_store(repo), role)
    if who not in keys:
        raise HubError("hub.untrusted", f"{who}: {why}")


def record(repo: Any, claim: dict[str, Any], key: Any, at: str | None = None) -> dict[str, Any]:
    """Sign *claim*, store it as an attestation and hold it; ``{oid, digest, signer}``."""
    from opentine.graph import Run, StepKind
    from opentine.policies import PolicySet
    from opentine.repository._attest import attest
    from opentine.repository._holds import HUB, hold_row

    problem = well_formed(claim)
    if problem:
        raise HubError("hub.malformed", problem)
    who = signer_of(key)
    run = Run(id="hub-record", model_info="opentine/hub", user_prompt=claim["convention"],
              policies=PolicySet().to_dict())  # fmt: skip
    run.add_step(StepKind.done, {"text": claim["convention"]})
    target = repo.put_run(run).run_id
    oid = attest(repo, target, claim, signer=who, key=key, algorithm="ed25519", signed_at=at)
    payload = repo.get(oid).payload()
    name = digest(payload)
    hold_row(repo, oid, f"{HUB}{name}")
    return {"oid": oid, "digest": name, "signer": who}


def held(repo: Any) -> list[dict[str, Any]]:
    """Every held hub record payload here, in digest order (unreadable ones skipped)."""
    from opentine.repository._holds import HUB, holds_path, read_holds

    out: dict[str, dict[str, Any]] = {}
    for row in read_holds(holds_path(repo)):
        if row["target"].startswith(HUB):
            try:
                payload = repo.get(row["oid"]).payload()
            except Exception:  # noqa: BLE001 - an unreadable record lists nothing
                continue
            if isinstance(payload, dict):
                out[digest(payload)] = payload
    return [out[k] for k in sorted(out)]


__all__ = ["CONVENTIONS", "DELIST", "DIGEST", "KINDS", "LISTING", "MODERATOR", "PUBLISHER",
           "REPORT", "HubError", "check_signer", "digest", "held", "opened", "record",
           "signed_at", "signer_of", "well_formed"]  # fmt: skip
