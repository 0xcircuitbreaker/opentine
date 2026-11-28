"""One-step SFT export with a signed exclusion proof (0.94): ``tine dataset export-sft``.

:func:`export` takes one held, **verified** dataset version (the gate of
``tine dataset materialize``), turns each member into a chat-format line
(:func:`opentine._sft_proof.line`), drops every line that the exclusion proof
(:mod:`opentine._sft_proof`) names, writes the rest to the SFT file and signs
an ``opentine.sft-export/1`` claim on an existing ``attestation`` (no new
kind), held as ``dataset-record:sft-export:...`` (never released)::

    {"convention": "opentine.sft-export/1", "dataset_version": ID, "name": NAME,
     "version": N, "members_digest": "sha256:...", "format": "messages/1",
     "sft_sha256": "sha256:...", "lines": K,
     "kept": [{"run": RUN, "line_sha256": "sha256:..."}],
     "excluded": [{"run": RUN, "reasons": [CATEGORY, ...]}], "withdrawn": [RUN],
     "proof": {"threshold": T, "canary_set": ["<hex>"], "holdouts": [FILE],
               "probe_sets": [FILE], "hits": {CATEGORY: {RUN: [...]}}},
     "at": TIME}

``FILE`` is ``{"sha256", "items"}``. The manifest file is the attestation
payload itself, so ``tine dataset verify-sft`` checks it with no repository
(:mod:`opentine._sft_verify`). The signer must be a pinned ``curator`` key
that is not an ``optimizer`` key, else the export refuses and writes nothing;
canaries are every registration the repository holds, counted or not (finding
more never weakens a check). Taint and canary checks always run; holdout and
probe checks run against the files given, which the proof lists.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine import _sft_proof as proof

CONVENTION = "opentine.sft-export/1"
FORMAT = "messages/1"
HOLD = "dataset-record:sft-export:"


def _items(repo: Any, record: str) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    from opentine._dataset_version import versions, withdrawals
    from opentine._eval_dataset import run_item

    row = next((v for v in versions(repo) if v["record"] == record), None)
    if row is None:
        raise KeyError(f"{record} is not a held dataset version")
    if row["verification"] != "verified":
        raise PermissionError(f"refusing to export {record}: {row['verification']}")
    claim = repo.get(record).payload()["claim"]
    gone, items, withdrawn = withdrawals(repo), [], []
    for member in claim["members"]:
        if member["run"] in gone:
            withdrawn.append(member["run"])
            continue
        try:
            run = repo.load_run(member["run"])
        except Exception as exc:  # noqa: BLE001 - an unreadable member refuses the export
            raise ValueError(f"member {member['run']} cannot be loaded: {exc}") from exc
        item = run_item(run, member["run"])
        items.append({**item, "metadata": {"content": member["content"]}})
    return claim, items, withdrawn


def _signer(repo: Any, key: Any) -> str:
    from opentine import _containment_records as records

    who = records.fingerprint(key)
    state = records.role_state(repo, who, "curator")
    if state != "verified":
        raise PermissionError(f"sft.signer: {state}")
    return who


def export(repo: Any, record: str, out: Path, manifest: Path, key: Any, at: str, *,
           holdouts: list[Path] = (), probes: list[Path] = (),
           threshold: float = 0.8) -> dict[str, Any]:  # fmt: skip
    """Write the SFT file and the signed manifest; the summary row (raises on refusal)."""
    from opentine import _canary
    from opentine import _containment_records as records
    from opentine._codec_io import atomic_write_bytes
    from opentine._contamination import THRESHOLD
    from opentine._dataset_taint import tainted

    if not 0.0 < threshold <= THRESHOLD:
        raise ValueError(f"the near-duplicate threshold is in (0, {THRESHOLD}]")
    _signer(repo, key)
    claim, items, withdrawn = _items(repo, record)
    refs = [proof.read_items(Path(p)) for p in holdouts]
    probe_refs = [proof.read_items(Path(p)) for p in probes]
    canaries = _canary.load(repo.path.parent)
    decided = proof.decide(items, taint=tainted(repo), canaries=canaries, holdouts=refs,
                           probes=probe_refs, threshold=threshold)  # fmt: skip
    reasons = decided["reasons"]
    kept = [item for item in items if item["run"] not in reasons]
    lines = [proof.line(item, record) for item in kept]
    data = b"".join(lines)
    body = {"convention": CONVENTION, "dataset_version": record, "name": claim["name"],
            "version": claim["version"], "members_digest": claim["members_digest"],
            "format": FORMAT, "sft_sha256": proof.sha(data), "lines": len(lines),
            "kept": [{"run": i["run"], "line_sha256": proof.sha(b)}
                     for i, b in zip(kept, lines, strict=True)],
            "excluded": [{"run": r, "reasons": c} for r, c in reasons.items()],
            "withdrawn": sorted(withdrawn),
            "proof": {"threshold": threshold,
                      "canary_set": sorted({c["canary_sha256"] for c in canaries}),
                      "holdouts": [d for d, _ in refs], "probe_sets": [d for d, _ in probe_refs],
                      "hits": decided["hits"]},
            "at": at}  # fmt: skip
    target = repo.get(record).payload()["target_id"]
    oid = records.record(repo, target, body, key, f"{HOLD}{claim['name']}:{body['sft_sha256']}")
    atomic_write_bytes(Path(out), data)
    payload = repo.get(oid).payload()
    import json

    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    atomic_write_bytes(Path(manifest), text.encode("utf-8"))
    return {"ok": True, "record": oid, "dataset_version": record, "name": claim["name"],
            "version": claim["version"], "out": Path(out).as_posix(),
            "manifest": Path(manifest).as_posix(), "sft_sha256": body["sft_sha256"],
            "lines": len(lines), "excluded": body["excluded"],
            "withdrawn": body["withdrawn"]}  # fmt: skip


__all__ = ["CONVENTION", "FORMAT", "HOLD", "export"]
