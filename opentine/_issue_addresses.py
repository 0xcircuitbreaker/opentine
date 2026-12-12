"""``tine lineage record --addresses ISSUE``: a variant cites the issue it fixes (0.94).

The variant record itself (``opentine.lineage.variant``) is unchanged. Each
``--addresses`` adds an **attestation** on the mutation run whose claim
follows ``opentine.lineage-addresses/1``, signed by the key that signed the
variant record and held under a ``dataset-record:addresses:`` row::

    {"convention": "opentine.lineage-addresses/1", "variant": "sha256:HEX",
     "issue": "iss-HEX16", "mutation_run": RUN, "signer": FP, "at": T}

An issue is cited only when a verified record of it exists
(:mod:`opentine._issue_record`). A citation only adds a check at promotion
(:mod:`opentine.promotion.issues`), so every signed citation of the candidate
counts, whoever signed it.
"""

from __future__ import annotations

from typing import Any

from opentine import _containment_records as records

CLAIM = "opentine.lineage-addresses/1"
HOLD = "dataset-record:addresses:"


def check(repo: Any, issues: list[str]) -> None:
    """Refuse an id that names no verified issue record (before anything is written)."""
    from opentine._issue_record import ID_RE, find

    for ident in sorted(set(issues)):
        if not ID_RE.fullmatch(ident):
            raise ValueError(f"--addresses names an issue id (iss-HEX16), not {ident!r}")
        if not any(r["verification"] == "verified" for r in find(repo, ident)):
            raise ValueError(f"no verified record of issue {ident}: record it first")


def record(repo: Any, *, variant: str, run: str, issues: list[str], key: Any,
           at: str) -> list[dict[str, str]]:  # fmt: skip
    """Sign one citation per issue; ``[{"issue", "record"}]``."""
    check(repo, issues)
    out = []
    signer = records.fingerprint(key)
    for ident in sorted(set(issues)):
        claim = {"convention": CLAIM, "variant": variant, "issue": ident, "mutation_run": run,
                 "signer": signer, "at": at}  # fmt: skip
        oid = records.record(repo, run, claim, key, f"{HOLD}{variant[7:23]}:{ident}")
        out.append({"issue": ident, "record": oid})
    return out


def addressed(repo: Any, run: str) -> list[str]:
    """The issues that signed citations on the mutation run *run* name."""
    from opentine._issue_record import ID_RE

    found = set()
    for row in records.scan(repo, (CLAIM,)):
        c = row["claim"]
        if (row["signed"] and c.get("signer") == row["signer"] and c.get("mutation_run") == run
                and isinstance(c.get("issue"), str) and ID_RE.fullmatch(c["issue"])):  # fmt: skip
            found.add(c["issue"])
    return sorted(found)


__all__ = ["CLAIM", "HOLD", "addressed", "check", "record"]
