"""Seeded report samples: a committed seed picks which runs a report examines (0.96).

``tine safety compliance sample commit`` draws a random 32-byte seed, writes it to a
file the caller keeps, and signs an attestation whose claim follows
``opentine.report-sample-commit/1``::

    {"convention": "opentine.report-sample-commit/1", "sample", "seed_sha256",
     "size", "population", "population_sha256", "committed_at"}

held for good as ``report-sample:<sample>``. Only the seed's SHA-256 is
signed, so the seed is fixed before anyone sees which runs it selects and
cannot be re-rolled until a favourable sample comes up. The population (every
run id it is drawn from) is fixed by its digest in the same claim, so whoever
holds the seed cannot drop a run it would select before the draw.

``draw`` reveals the seed and ranks every run id of the population by
``SHA-256(seed || 0x00 || run id)``; the ``size`` lowest are the sample.
:func:`verify` recomputes everything offline from the document: the commitment
verifies under a pinned ``policy`` key (never an ``optimizer`` key), the seed
hashes to the committed value, the size is the committed size and the selection
is exactly the recomputed one. Given the population independently (``--runs``)
it must match the document's, so dropping an inconvenient run shows.
"""

from __future__ import annotations

import hashlib
from typing import Any

from opentine import _incident_rules as rules
from opentine._compliance import NOTICE
from opentine._signed_record import NAME

CONVENTION = "opentine.report-sample-commit/1"
KIND = "opentine.report-sample"
ROLE = "policy"
MAX_POPULATION = 1_000_000


def _rank(seed: bytes, run: str) -> bytes:
    return hashlib.sha256(seed + b"\x00" + run.encode("utf-8")).digest()


def population(runs: list[str]) -> list[str]:
    if not runs or len(runs) > MAX_POPULATION or not all(isinstance(r, str) and r for r in runs):
        raise ValueError("the population is a non-empty list of run ids")
    if len(set(runs)) != len(runs):
        raise ValueError("the population names a run twice")
    return sorted(runs)


def population_sha256(runs: list[str]) -> str:
    return hashlib.sha256("\n".join(runs).encode("utf-8")).hexdigest()


def select(seed: bytes, runs: list[str], size: int) -> list[str]:
    """The *size* runs of *runs* with the lowest seeded rank, in rank order."""
    return sorted(population(runs), key=lambda r: (_rank(seed, r), r))[:size]


def commit_claim(sample: str, seed: bytes, size: int, describe: str, now_ms: int,
                 runs: list[str]) -> dict:  # fmt: skip
    if not NAME.fullmatch(sample) or type(size) is not int or size < 1:
        raise ValueError("a sample has a name and a positive size")
    pop = population(runs)
    return {"convention": CONVENTION, "sample": sample,
            "seed_sha256": hashlib.sha256(seed).hexdigest(), "size": size,
            "population": describe, "population_sha256": population_sha256(pop),
            "committed_at": rules.rfc3339(now_ms)}  # fmt: skip


def commit(repo: Any, claim: dict[str, Any], key: Any) -> str:
    from pathlib import Path

    from opentine._key_roles_pin import granting
    from opentine._signing_pins import key_fingerprint
    from opentine.graph import Run, StepKind
    from opentine.policies import PolicySet
    from opentine.repository._attest import attest
    from opentine.repository._holds import REPORT_SAMPLE, hold_row

    signer = key_fingerprint(key.public_key().public_bytes_raw())
    keys, why = granting(Path(repo.path), ROLE)
    if signer not in keys:
        raise ValueError(f"{signer}: {why}; a sample seed is committed by a pinned policy key")
    if claim["sample"] in held(repo):
        raise ValueError(f"sample {claim['sample']!r} already has a committed seed")
    run = Run(id=f"report-sample-{claim['sample']}", model_info="opentine/report-sample",
              user_prompt=claim["population"], policies=PolicySet().to_dict())  # fmt: skip
    run.add_step(StepKind.done, {"text": claim["seed_sha256"]})
    oid = attest(repo, repo.put_run(run).run_id, claim, signer=signer, key=key,
                 algorithm="ed25519")  # fmt: skip
    hold_row(repo, oid, REPORT_SAMPLE + claim["sample"])
    return oid


def held(repo: Any) -> dict[str, list[str]]:
    from opentine.repository._holds import REPORT_SAMPLE, holds_path, read_holds

    out: dict[str, list[str]] = {}
    for row in read_holds(holds_path(repo)):
        if row["target"].startswith(REPORT_SAMPLE):
            out.setdefault(row["target"][len(REPORT_SAMPLE) :], []).append(row["oid"])
    return out


def commitment(repo: Any, sample: str) -> tuple[str | None, dict | None, str | None]:
    """``(oid, claim, None)`` for the one verified commitment of *sample*, else a problem."""
    from pathlib import Path

    from opentine._key_roles_pin import granting
    from opentine._signing_pins import used_key_fingerprint
    from opentine.attest_signing import verify_attestation

    oids = held(repo).get(sample, [])
    if len(oids) != 1:
        return None, None, f"sample {sample!r} has {len(oids)} committed seeds (needs one)"
    try:
        payload = repo.get(oids[0]).payload()
    except Exception:  # noqa: BLE001 - reported, not raised
        return None, None, "the commitment cannot be read"
    claim = payload.get("claim") if isinstance(payload, dict) else None
    if (
        not isinstance(claim, dict)
        or claim.get("convention") != CONVENTION
        or not isinstance(claim.get("population_sha256"), str)
    ):
        return None, None, f"not an {CONVENTION} claim with a committed population"
    result = verify_attestation(payload, trust_embedded=True)
    if not result.ok or result.algorithm != "ed25519":
        return None, None, f"commitment signature {result.state}"
    if used_key_fingerprint(payload.get("signature")) != payload.get("signer"):
        return None, None, "the signer field does not name the key that signed"
    keys, why = granting(Path(repo.path), ROLE)
    if payload.get("signer") not in keys:
        return None, None, why
    return oids[0], claim, None


def draw(repo: Any, sample: str, seed: bytes, runs: list[str]) -> dict[str, Any]:
    oid, claim, problem = commitment(repo, sample)
    if problem:
        raise ValueError(problem)
    if hashlib.sha256(seed).hexdigest() != claim["seed_sha256"]:
        raise ValueError("the seed does not hash to the committed seed_sha256")
    pop = population(runs)
    if population_sha256(pop) != claim["population_sha256"]:
        raise ValueError("the population is not the one the commitment fixes")
    return {"kind": KIND, "notice": NOTICE, "counsel_review": "outstanding", "sample": sample,
            "commitment": oid, "seed": seed.hex(), "seed_sha256": claim["seed_sha256"],
            "size": claim["size"], "population_sha256": population_sha256(pop),
            "population": pop, "selected": select(seed, pop, claim["size"])}  # fmt: skip


def verify(repo: Any, doc: Any, runs: list[str] | None = None) -> list[str]:
    """Every reason *doc* is not the sample its commitment fixes (empty: it is)."""
    keys = ("kind", "notice", "counsel_review", "sample", "commitment", "seed", "seed_sha256",
            "size", "population_sha256", "population", "selected")  # fmt: skip
    if not isinstance(doc, dict) or set(doc) != set(keys) or doc["kind"] != KIND:
        return [f"not an {KIND} document"]
    if doc["notice"] != NOTICE or doc["counsel_review"] != "outstanding":
        return [f"the document does not carry the notice {NOTICE!r}"]
    oid, claim, problem = commitment(repo, str(doc["sample"]))
    if problem:
        return [problem]
    try:
        seed = bytes.fromhex(doc["seed"])
        pop = population(doc["population"])
    except (TypeError, ValueError) as exc:
        return [f"unreadable seed or population: {exc}"]
    problems = []
    if doc["commitment"] != oid:
        problems.append("the document names another commitment")
    if (
        hashlib.sha256(seed).hexdigest() != claim["seed_sha256"]
        or doc["seed_sha256"] != claim["seed_sha256"]
    ):
        problems.append("the seed is not the committed seed")
    if doc["size"] != claim["size"]:
        problems.append(f"size {doc['size']} is not the committed {claim['size']}")
    if doc["population"] != pop or doc["population_sha256"] != population_sha256(pop):
        problems.append("the population is not sorted or its digest does not match")
    elif doc["population_sha256"] != claim["population_sha256"]:
        problems.append("the population is not the one the commitment fixes")
    if runs is not None and pop != sorted(runs):
        problems.append("the population is not the independently listed runs")
    if doc["selected"] != select(seed, pop, claim["size"]):
        problems.append("the selected runs are not the ones the committed seed selects")
    return problems


__all__ = ["CONVENTION", "KIND", "ROLE", "commit", "commit_claim", "commitment", "draw", "held",
           "population", "population_sha256", "select", "verify"]  # fmt: skip
