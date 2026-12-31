"""The ``timestamp`` checks of ``tine verify --offline`` (0.31.0).

One check per RFC 3161 token stored beside the run (``_timestamp_sidecar``),
each verified by :func:`opentine._tsp_verify.verify_token` against the run's
recomputed digest and the local TSA roots: ``--tsa-roots FILE.pem`` plus the
``timestampAuthorities`` of ``--trusted-root`` when one is given. The latter
anchor only a genTime inside their ``validFor`` window, so a retired TSA does
not vouch for tokens dated after its retirement (earlier tokens still verify). With no token
and no ``--tsa-roots`` nothing is added, so older reports are unchanged.
Timestamp checks are never required: a token adds evidence of *when*, never
of *who*.

0.39 (X20): a token bound to ``sig:sha256:<hex>`` must cover one of the
signature blocks the run stores now (``timestamp.signature-mismatch``
otherwise). Its section entry carries ``binding: "signature"``. The report's
``signing_time`` is the earliest passing one over the block that verified; a
token over any other stored block is listed and dates only that block.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
from typing import Any

from opentine._verify_report import Check

NAME = "timestamp"


def _roots(args: argparse.Namespace) -> tuple[list[Any], list[Any], str]:
    """``(certificates, (chain, window) anchors, trust basis)``.

    ``ValueError`` names an unreadable file.
    """
    from cryptography import x509

    certs: list[Any] = []
    windowed: list[Any] = []
    basis: list[str] = []
    pem = getattr(args, "tsa_roots", None)
    if pem:
        raw = Path(pem).read_bytes()
        try:
            certs.extend(x509.load_pem_x509_certificates(raw))
        except ValueError:
            raise ValueError(f"--tsa-roots {Path(pem).name} holds no PEM certificate") from None
        basis.append(f"--tsa-roots {Path(pem).name} sha256 {hashlib.sha256(raw).hexdigest()}")
    trusted = getattr(args, "trusted_root", None)
    if trusted:
        from opentine._trusted_root import load_trusted_root

        tsas = load_trusted_root(trusted).timestamp_authorities
        windowed.extend(tsas)
        if tsas:
            basis.append(f"timestampAuthorities of {Path(trusted).name}")
    return certs, windowed, "; ".join(basis) or "none: no TSA root supplied"


def timestamp_checks(
    args: argparse.Namespace, path: Path, integrity: Any
) -> tuple[list[Check], list[dict[str, Any]]]:
    """The checks and the report's additive ``timestamps`` section."""
    from opentine import _timestamp_sidecar as sidecar
    from opentine._tsp_verify import verify_token

    asked = bool(getattr(args, "tsa_roots", None))
    try:
        entries = sidecar.load(path)
    except (OSError, ValueError) as exc:
        return [Check(NAME, "fail", "timestamp.malformed", str(exc), "none")], []
    if not entries:
        if not asked:
            return [], []
        return [Check(NAME, "not-applicable", "timestamp.absent", "no timestamp token")], []
    bound = sidecar.bound_string(integrity)
    if bound is None:
        detail = "not checked: the digest already failed"
        return [Check(NAME, "not-applicable", "timestamp.integrity-failed", detail, "none")], []
    try:
        roots, windowed, basis = _roots(args)
    except (OSError, ValueError) as exc:
        return [Check(NAME, "fail", "timestamp.roots-unreadable", str(exc), "none")], []
    sig_bounds = sidecar.signature_bounds(path)
    checks, section = [], []
    for stored, token in entries:
        binding = "signature" if stored.startswith(sidecar.SIG_PREFIX) else "root"
        if binding == "signature" and stored not in sig_bounds:
            outcome, reason, info = "fail", "timestamp.signature-mismatch", {}
            detail = f"token covers {stored}, a signature this run does not carry"
        elif binding == "root" and stored != bound:
            outcome, reason, info = "fail", "timestamp.bound-mismatch", {}
            detail = f"token is bound to {stored}, the run is now {bound}"
        else:
            policies = tuple(getattr(args, "tsa_policy", None) or ())
            verdict = verify_token(
                token, stored.encode("utf-8"), roots, windowed, policies=policies
            )
            reason, detail, info = verdict.reason, verdict.detail, verdict.info
            outcome = "pass" if verdict.ok else "fail"
            if verdict.no_roots:
                outcome = "unavailable-offline"
        checks.append(Check(NAME, outcome, reason, detail, basis))
        entry = {"bound": stored, "binding": binding, "outcome": outcome, "reason": reason}
        section.append({**entry, **info})
    return checks, section


def signing_times(section: list[dict[str, Any]] | None) -> dict[str, str]:
    """``{sig: binding: earliest genTime}`` of the passing tokens over a signature.

    Keyed by the block each token covers: only the entry for the block a verdict
    rests on is that verdict's signing time (``_key_lifecycle_verify.signed_at``).
    """
    times: dict[str, str] = {}
    for entry in section or []:
        when, bound = entry.get("gen_time"), entry.get("bound")
        if not (isinstance(when, str) and when and isinstance(bound, str)):
            continue
        if entry.get("binding") == "signature" and entry.get("outcome") == "pass":
            times[bound] = min(when, times.get(bound, when))
    return times


__all__ = ["signing_times", "timestamp_checks"]
