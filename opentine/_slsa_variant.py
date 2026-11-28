"""The checked inputs of a lineage variant's SLSA provenance (0.95).

A variant's dependencies come from its signed ``opentine.lineage.variant``
record and the files the lineage folder keeps beside it. Before any of them is
exported: the record must be Ed25519-signed by its signer and filed under its
own variant id; each eval file must hash to the ``verdicts_sha256`` the record
signs and every verdict in it must verify; a cited decision file must hash to
the digest the record cites. A substituted file is ``slsa.evidence-mismatch``.
The whole ancestry must also pass ``tine lineage check`` with the repository's
eval-signer trust, taint and memory-quarantine findings included: a dropped
parent record, an untrusted or optimizer verdict signer, a malformed claim or a
tainted ancestor is ``slsa.lineage-invalid``, never exported.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from opentine._export_dsse import ExportError

_VARIANT = re.compile(r"sha256:[0-9a-f]{64}")


def _record(variant: str, folder: Path) -> dict[str, Any]:
    from opentine._lineage import loads, signed

    path = folder / "variants" / f"{variant[7:]}.json"
    try:
        payload = loads(path.read_bytes())
    except FileNotFoundError as exc:
        raise ExportError("slsa.variant-unknown", f"no lineage record for {variant}") from exc
    except (OSError, ValueError) as exc:
        raise ExportError("slsa.variant-unknown", f"lineage record unreadable: {exc}") from exc
    claim = payload.get("claim") if isinstance(payload, dict) else None
    if not signed(payload) or not isinstance(claim, dict) or claim.get("variant") != variant:
        raise ExportError("slsa.variant-unsigned",
                          f"the record of {variant} is not signed by its signer")  # fmt: skip
    return claim


def _check_evals(claim: dict[str, Any], folder: Path, files: dict[str, bytes]) -> None:
    from opentine._eval_run import verify_eval

    for entry in claim.get("evals") or []:
        name = f"evals/{entry['eval'][7:]}.jsonl"
        raw = files.get(name)
        if raw is None or hashlib.sha256(raw).hexdigest() != entry.get("verdicts_sha256"):
            raise ExportError("slsa.evidence-mismatch",
                              f"{name} is missing or not what the record signs")  # fmt: skip
        checked = verify_eval(folder / name)
        if not checked["ok"] or checked["eval"] != entry["eval"]:
            raise ExportError("slsa.eval-unverified", f"{name} does not verify")


def _check_decision(claim: dict[str, Any], files: dict[str, bytes]) -> None:
    cited = claim.get("decision")
    if not isinstance(cited, dict):
        return
    raw = files.get(f"decisions/{cited.get('sha256')}.json")
    if raw is None or hashlib.sha256(raw).hexdigest() != cited.get("sha256"):
        raise ExportError("slsa.evidence-mismatch", "the cited decision file is missing "
                          "or not the one the record cites")  # fmt: skip


def _check_lineage(variant: str, files: dict[str, bytes], root: Path | None) -> None:
    from opentine._integrity_run import lineage_findings
    from opentine._lineage_check import check
    from opentine._lineage_trust import load_trust
    from opentine._memory_quarantine import lineage_findings as memory

    row = check(files, variant, load_trust(root))
    found = list(row["findings"])
    if root is not None:
        variants = [variant, *row["ancestors"]]
        found += lineage_findings(root, files, variants) + memory(root, files, variants)
    if found:
        codes = sorted({f["code"] for f in found})
        raise ExportError("slsa.lineage-invalid", f"{variant}: {', '.join(codes)}")


def variant_inputs(variant: str, folder: Path,
                   root: Path | None = None) -> tuple[dict[str, Any], list[tuple]]:  # fmt: skip
    """``(claim, evidence rows)`` of a variant whose every input checks."""
    from opentine._lineage import read_folder
    from opentine._lineage_claim import evidence

    if not _VARIANT.fullmatch(variant or ""):
        raise ExportError("slsa.variant-unknown", "a variant is named sha256:HEX")
    claim = _record(variant, folder)
    files = read_folder(folder)
    _check_evals(claim, folder, files)
    _check_decision(claim, files)
    _check_lineage(variant, files, root)
    return claim, evidence(claim, files)


__all__ = ["variant_inputs"]
