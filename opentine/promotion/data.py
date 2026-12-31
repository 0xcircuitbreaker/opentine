"""Training data and contradiction probes at promotion (0.92).

``tine promote --training-data FILE`` (repeatable) runs the training check of
:mod:`opentine._data_rules` on each dataset the candidate was trained on, before
the label can move: a tainted dataset or a failed audit always refuses; a
self-generated dataset without a counting audit, one without a pinned
curator's derivation record, or one whose reasoning-trace claim
(:mod:`opentine._cot_claim`, 0.93) is missing, contradicted or unreadable
refuses under the rsi profile or the pinned ``data`` rule and is advisory
otherwise (owner decision D12). The probe check
(:func:`opentine._probe_report.findings`) runs inside the promotion gate.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine.promotion._types import Findings


def training_findings(policy: dict[str, Any], repo_path: Path | None,
                      paths: list[Path]) -> Findings:  # fmt: skip
    """``(refusals, advisories)`` of training on the datasets at *paths*."""
    from opentine._data_fingerprint import FingerprintError, describe_file
    from opentine._data_rules import cot, rules, training
    from opentine._data_status import status

    if not paths:
        return [], []
    from opentine.promotion.judges import _repo

    repo = _repo(repo_path)
    if repo is None:
        return [{"code": "promote.training-data", "detail": "no repository to read"}], []
    rule = rules(repo.path, policy.get("profile"))
    refusals, advisories = [], []
    for path in paths:
        try:
            found = status(repo, describe_file(path))
        except (OSError, FingerprintError) as exc:
            refusals.append({"code": "promote.training-data", "detail": f"{path}: {exc}"})
            continue
        judged = training(repo, found, rule)
        try:
            claimed = cot(repo, path, found, rule)  # 0.93: reasoning traces in the objective
        except (OSError, FingerprintError) as exc:
            claimed = {"refusals": [{"code": "dataset.cot-claim-unreadable",
                                     "detail": f"{path}: {exc}"}], "advisories": []}  # fmt: skip
        judged = {k: judged[k] + claimed[k] for k in ("refusals", "advisories")}
        refusals += [{**r, "code": "promote." + r["code"]} for r in judged["refusals"]]
        advisories += [{**a, "code": a["code"].replace("advisory:", "advisory:promote.", 1)}
                       for a in judged["advisories"]]  # fmt: skip
    return refusals, advisories


__all__ = ["training_findings"]
