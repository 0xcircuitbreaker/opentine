"""Offline check of an SFT export (0.94): ``tine dataset verify-sft MANIFEST --sft FILE``.

Needs no repository. ``fail`` codes (command level):

``sft.signature``    the manifest's Ed25519 signature does not verify, its
                     ``signer`` is not the key that signed, it is not the
                     ``--signer`` fingerprint asked for, or no ``--signer`` was given.
``sft.manifest``     the claim is not an ``opentine.sft-export/1`` manifest, or
                     its lists disagree (a run both kept and excluded, a run kept
                     twice, an excluded run without a reason, a line count off).
``sft.digest``       the SFT file's bytes, a line's digest or a line's run
                     differ from the manifest.
``sft.proof``        a kept run is named by the proof's own hits.
``sft.proof-input``  a reference file given here (``--holdout``, ``--probe-set``)
                     is not one the proof lists, a ``--canary-file`` canary
                     is not in the proof's canary set, or the export's
                     near-duplicate threshold is looser than ``--threshold``.
``sft.leak``         recomputed on the kept lines with the files given here, a
                     canary, holdout, near-duplicate or probe is found.

``advisory: sft.unchecked`` names a category the verifier was not given the
inputs to recompute; it never blocks unless ``--strict``. Taint cannot be
recomputed offline (it is the repository's held records): the proof's own
taint list is checked for consistency only.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine import _sft_proof as proof
from opentine._sft_export import CONVENTION


def _f(level: str, code: str, message: str) -> dict[str, str]:
    return {"level": level, "code": code, "message": message}


def _signature(payload: dict[str, Any], signer: str | None) -> list[dict[str, str]]:
    from opentine._signing_pins import used_key_fingerprint
    from opentine.attest_signing import verify_attestation

    result = verify_attestation(payload, trust_embedded=True)
    used = used_key_fingerprint(payload.get("signature"))
    if not (result.ok and result.algorithm == "ed25519" and used == payload.get("signer")):
        return [_f("fail", "sft.signature", "the manifest's signature does not verify")]
    if signer is not None and used != signer:
        return [_f("fail", "sft.signature", f"signed by {used}, not {signer}")]
    return []


def _lists(claim: dict[str, Any]) -> list[dict[str, str]]:
    kept = [r.get("run") for r in claim["kept"]]
    out = [r.get("run") for r in claim["excluded"]]
    bad = len(set(kept)) != len(kept) or set(kept) & set(out) or claim["lines"] != len(kept)
    if bad or any(not r.get("reasons") for r in claim["excluded"]):
        return [_f("fail", "sft.manifest", "kept and excluded runs disagree")]
    hits = claim["proof"].get("hits") or {}
    named = {r for rows in hits.values() if isinstance(rows, dict) for r in rows}
    if named & set(kept):
        return [_f("fail", "sft.proof", f"{len(named & set(kept))} kept run(s) the proof names")]
    return []


def _parse(data: bytes) -> list[dict[str, Any]] | None:
    from opentine import _json_shallow

    try:
        rows = [_json_shallow.loads(raw.decode("utf-8")) for raw in data.split(b"\n") if raw]
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    ok = all(isinstance(r, dict) and isinstance(r.get("messages"), list)
             and isinstance(r.get("metadata") or {}, dict) for r in rows)  # fmt: skip
    return rows if ok else None


def _items(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for row in rows:
        said = {m.get("role"): m.get("content") for m in row["messages"] if isinstance(m, dict)}
        run = (row.get("metadata") or {}).get("run")
        out.append({"run": run, "input": str(said.get("user")),
                    "output": str(said.get("assistant"))})  # fmt: skip
    return out


def verify(manifest: dict[str, Any], sft: bytes, *, holdouts: list[Path] = (),
           probes: list[Path] = (), canary_texts: list[str] | None = None,
           signer: str | None = None, threshold: float = 0.8) -> dict[str, Any]:  # fmt: skip
    """The report of one SFT export: ``ok``, findings and what was recomputed.

    With no *signer* the report is never ok: an embedded key proves only that
    some key signed. Near-duplicates are recomputed at *threshold* (the
    verifier's, never looser than the manifest's own).
    """
    findings = _signature(manifest, signer)
    if signer is None:
        findings.append(_f("fail", "sft.signature", "no --signer given: any key could sign"))
    if not (isinstance(threshold, float | int) and 0.0 < threshold <= 1.0):
        raise ValueError("threshold is in (0, 1]")
    claim = manifest.get("claim") if isinstance(manifest, dict) else None
    keys = ("kept", "excluded", "proof", "lines", "sft_sha256")
    if not (isinstance(claim, dict) and claim.get("convention") == CONVENTION
            and all(k in claim for k in keys)):  # fmt: skip
        return {"ok": False, "findings": [*findings, _f("fail", "sft.manifest", "no manifest")],
                "lines": 0, "excluded": 0, "recomputed": []}  # fmt: skip
    rows_ok = all(isinstance(claim[k], list) and all(
        isinstance(r, dict) and isinstance(r.get("run"), str | None) for r in claim[k])
        for k in ("kept", "excluded"))  # fmt: skip
    if not (rows_ok and isinstance(claim["proof"], dict)):
        return {"ok": False, "findings": [*findings, _f("fail", "sft.manifest", "malformed rows")],
                "lines": 0, "excluded": 0, "recomputed": []}  # fmt: skip
    findings += _lists(claim)
    rows = _parse(sft)
    lines = [raw + b"\n" for raw in sft.split(b"\n") if raw]
    if proof.sha(sft) != claim["sft_sha256"] or rows is None or [
        (r.get("run"), r.get("line_sha256")) for r in claim["kept"]
    ] != [((row.get("metadata") or {}).get("run"), proof.sha(b))
          for row, b in zip(rows, lines, strict=False)]:  # fmt: skip
        findings.append(_f("fail", "sft.digest", "the SFT file is not the one the manifest signs"))
    items = _items(rows or [])
    given = claim["proof"]
    refs = [proof.read_items(Path(p)) for p in holdouts]
    probe_refs = [proof.read_items(Path(p)) for p in probes]
    pairs = [(d, given.get("holdouts") or []) for d, _ in refs]
    pairs += [(d, given.get("probe_sets") or []) for d, _ in probe_refs]
    for desc, listed in pairs:
        if desc not in listed:
            text = f"reference {desc['sha256']} was not checked by the export"
            findings.append(_f("fail", "sft.proof-input", text))
    rows_c = None
    if canary_texts is not None:
        rows_c = proof.canary_rows(canary_texts)
        if {r["canary_sha256"] for r in rows_c} - set(given.get("canary_set") or []):
            findings.append(_f("fail", "sft.proof-input", "a canary the export did not look for"))
    claimed = given.get("threshold")
    number = isinstance(claimed, float | int) and not isinstance(claimed, bool)
    limit: float = claimed if number and claimed else 0.0
    if not 0.0 < limit <= threshold:
        findings.append(
            _f(
                "fail",
                "sft.proof-input",
                f"the export's threshold {claimed!r} is looser than {threshold}",
            )
        )
    else:
        threshold = float(limit)
    found = proof.decide(items, taint=None, canaries=rows_c, holdouts=refs if holdouts else None,
                         probes=probe_refs if probes else None, threshold=threshold)  # fmt: skip
    done = sorted(found["hits"])
    if found["reasons"]:
        cats = sorted({c for v in found["reasons"].values() for c in v})
        findings.append(_f("fail", "sft.leak", f"{len(found['reasons'])} kept line(s) hold "
                                               f"{', '.join(cats)} items"))  # fmt: skip
    for category in proof.CATEGORIES:
        if category != "tainted" and category not in done:
            findings.append(_f("advisory", "sft.unchecked", f"{category} not recomputed"))
    return {"ok": not any(f["level"] == "fail" for f in findings), "findings": findings,
            "lines": len(lines), "excluded": len(claim["excluded"]),
            "recomputed": done}  # fmt: skip


__all__ = ["verify"]
