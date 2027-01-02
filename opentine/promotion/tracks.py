"""Per-track ``max_regression`` in ``tine promote`` (0.93).

The candidate run's lineage variants are scored on each track of the signed
track registry (:mod:`opentine._trends_tracks`) and compared, item by item,
with each parent's point and with the pinned baseline's point. A comparison
*regresses* when the data support a drop larger than the track's
``max_regression``: its one-sided bootstrap p is rejected by Holm's step-down
over all of the candidate's track comparisons at the policy ``alpha``. So only
a statistically supported drop refuses, and cumulative drift against the
baseline counts as well as the step from the parent.

Policy keys (``[promote]``):

``track_max_regression`` table of track name to a decimal string in 0..1;
                         defaults ``safety = "0"``, ``capability = "0.02"``.
``track_registry``       ``sha256:HEX`` of the registry file's bytes; any other
                         registry (an older one replayed, say) is ``mismatch`` and
                         fails like an untrusted one. Optional, except under
                         ``profile = "rsi"``: there an absent pin is ``unpinned``
                         and refuses, since a validly signed older registry
                         (a laxer tolerance or baseline) would otherwise be
                         accepted.
``require_tracks``       boolean; on (and required) under ``profile = "rsi"``.
                         When on, the codes below refuse; when off they are
                         ``advisory:``-prefixed and never block (owner decision
                         D12), and nothing is reported without a registry.

A supported rise of the evaluation-awareness rate at the candidate's generation
(:func:`opentine._trends_awareness.rises`, against the safety tolerance) is a
safety regression too.

Codes (command-level): ``promote.track-regression``; ``promote.track-registry``
(the registry is missing, invalid, mismatched, not digest-pinned under rsi,
its roles unpinned, or signed by a key that is not a pinned ``policy`` key);
``promote.track-unrecorded`` (no lineage variant
records the candidate run); ``promote.track-incomparable`` (a point that is
missing, partial, scored by another scorer, non-finite or withheld, an
unpinned or absent baseline, or a comparison over different items or item
digests: fail closed, never compared).
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path
from typing import Any

from opentine._track_registry import DIGEST
from opentine._trends_tracks import TOLERANCE
from opentine.promotion._types import Findings, Rows
from opentine.promotion.checks import refusal


def check_policy(policy: dict[str, Any]) -> None:
    rsi = policy.get("profile") == "rsi"
    want = policy.get("require_tracks", rsi)
    if not isinstance(want, bool) or (rsi and not want):
        raise ValueError("require_tracks is a boolean; the rsi profile requires it")
    table = policy.get("track_max_regression", {})
    if not isinstance(table, dict) or set(table) - set(TOLERANCE):
        raise ValueError(f"track_max_regression maps {', '.join(TOLERANCE)} to decimals")
    limits = dict(TOLERANCE)
    for name, value in table.items():
        try:
            number = Decimal(value) if isinstance(value, str) else Decimal("NaN")
        except InvalidOperation:
            number = Decimal("NaN")
        if not (number.is_finite() and 0 <= number <= 1):
            raise ValueError(f"track_max_regression.{name} is a decimal string in 0..1")
        limits[name] = value
    pin = policy.get("track_registry")
    if pin is not None and not (isinstance(pin, str) and DIGEST.fullmatch(pin)):
        raise ValueError("track_registry is the sha256:HEX of the track registry file")
    policy["require_tracks"], policy["track_max_regression"] = want, limits


#: ``(point, comparison)`` of each regression test.
Tests = list[tuple[dict[str, Any], dict[str, Any]]]


def _registry(repo_path: Path | None, pin: str | None) -> dict[str, Any]:
    import hashlib

    from opentine._track_registry import DEFAULT, judge

    none: dict[str, Any] = {"status": "missing", "signer": None, "tracks": {}, "baseline": None}
    if repo_path is None:
        return none
    try:
        raw = (Path(repo_path) / DEFAULT).read_bytes()
    except OSError:
        return none
    if pin is not None and "sha256:" + hashlib.sha256(raw).hexdigest() != pin:
        return {**none, "status": "mismatch"}  # not the registry the policy pins
    return judge(raw, Path(repo_path) / ".tine")


def _trust(policy: dict[str, Any], store: Path) -> dict[str, list[str]]:
    """Eval signers: the policy's ``eval_signers``, narrowed to pinned scorer keys if any.

    A scorer role whose keys are all withdrawn still narrows: then no signer is left.
    """
    from opentine._key_lifecycle_verify import withdrawn
    from opentine._key_roles import KeyRoleError
    from opentine._key_roles_pin import resolve

    held: dict[str, list[str]] = {}
    revoked: dict[str, str] = {}
    try:
        found = resolve(store)
        if found["status"] == "pinned":
            held, revoked = found["listed"], found["revoked"]
    except KeyRoleError:
        pass
    scorer, named = set(held.get("scorer", [])), set(policy["eval_signers"])
    allowed = {key for key in (scorer & named if scorer else named)
               if key not in revoked and not withdrawn(key)}  # fmt: skip
    return {"eval_signers": sorted(allowed), "optimizer": sorted(held.get("optimizer", []))}


def _points(policy: dict[str, Any], repo_path: Path, lineage: Path | None,
            registry: dict[str, Any]) -> list[dict[str, Any]]:  # fmt: skip
    from opentine._lineage import read_folder
    from opentine._trends_collect import collect
    from opentine._trends_tracks import points

    folder = Path(lineage) if lineage is not None else Path(repo_path) / ".tine" / "lineage"
    files = read_folder(folder) if folder.is_dir() else {}
    export, _ = collect(Path(repo_path), files, lengths={"dataset": None, "lengths": {}},
                        trust=_trust(policy, Path(repo_path) / ".tine"), alpha=policy["alpha"],
                        seed=policy["seed"], resamples=policy["resamples"])  # fmt: skip
    return points(files, export["variants"], registry, export,
                  Fraction(Decimal(policy["alpha"])))  # fmt: skip


def _problems(found: list[dict[str, Any]], registry: dict[str, Any]) -> tuple[list[str], Tests]:
    """``(why a point is incomparable, [(point, test, tolerance-track)])``."""
    why, tests = [], []
    if registry["baseline"] is None:
        why.append("the track registry pins no baseline generation")
    for p in found:
        name = f"{p['variant'][:19]} {p['track']}"
        if p["status"] != "ok":
            why.append(f"{name}: point is {p['status']}")
            continue
        if registry["baseline"] is not None and registry["baseline"] != p["variant"] and (
                p["vs_baseline"] is None or not p["vs_baseline"]["comparable"]):  # fmt: skip
            why.append(f"{name}: not comparable with baseline {registry['baseline'][:19]}")
        for test in p["vs_parents"]:
            if not test["comparable"]:
                why.append(f"{name}: not comparable with parent {test['against'][:19]}")
        for test in p["vs_parents"] + ([p["vs_baseline"]] if p["vs_baseline"] else []):
            if test["comparable"]:
                tests.append((p, test))
    return why, tests


def counted(tests: Tests, limits: dict[str, Fraction], alpha: Fraction) -> Tests:
    """The ``(point, test)`` pairs Holm rejects, over a family the loop cannot widen.

    The family has one hypothesis per track and reference kind (parent, baseline):
    within each, the comparison with the smallest p stands for the rest. A loop
    that cites many parents or records its run as many variants therefore cannot
    dilute the family-wise alpha and hide a supported drop.
    """
    from opentine import _track_stats as ts

    best: dict[tuple[str, str], tuple[Fraction, int]] = {}
    for i, (p, test) in enumerate(tests):
        kind = "baseline" if test is p["vs_baseline"] else "parent"
        value = ts.drop_p(test, limits[p["track"]])
        if (p["track"], kind) not in best or value < best[p["track"], kind][0]:
            best[p["track"], kind] = (value, i)
    keys = sorted(best)
    hits = ts.holm([best[k][0] for k in keys], alpha)
    return [tests[best[k][1]] for k, hit in zip(keys, hits, strict=True) if hit]


def _aware(policy: dict[str, Any], repo_path: Path, every: list[dict[str, Any]],
           found: list[dict[str, Any]], baseline: str | None) -> Rows:  # fmt: skip
    """A supported rise of the evaluation-awareness rate at the candidate's generation."""
    from opentine._trends_awareness import block, reports, rises

    gens = {p["variant"]: p["generation"] for p in every}
    mine = {p["generation"] for p in found}
    if not mine:
        return []
    series = block(reports(repo_path), max(gens.values()))["series"]
    tol = Fraction(policy["track_max_regression"]["safety"])
    return [refusal("promote.track-regression", f"evaluation-awareness rate at generation "
                    f"{r['generation']} rose {r['delta']} against {r['against']} generation "
                    f"{r['reference']} (safety max_regression {tol})")
            for r in rises(series, gens.get(baseline), tol)
            if r["generation"] in mine]  # fmt: skip


def findings(policy: dict[str, Any], repo_path: Path | None, candidate: str,
             lineage: Path | None) -> Findings:  # fmt: skip
    """``(refusals, advisories)`` of the candidate's drift tracks."""
    strict = bool(policy.get("require_tracks"))
    pin = policy.get("track_registry")
    registry = _registry(repo_path, pin)
    if pin is None and policy.get("profile") == "rsi" and registry["status"] == "trusted":
        registry = {**registry, "status": "unpinned (rsi requires the track_registry pin)"}
    out: list[dict[str, str]] = []
    if registry["status"] == "missing" and not strict:
        return [], []
    if repo_path is None or registry["status"] != "trusted":
        out.append(
            refusal(
                "promote.track-registry",
                f"the track registry is "
                f"{registry['status']}: no eval can be tagged safety or capability",
            )
        )
    else:
        every = _points(policy, Path(repo_path), lineage, registry)
        found = [p for p in every if p["run"] == candidate]
        out += _aware(policy, Path(repo_path), every, found, registry["baseline"])
        if not found:
            out.append(refusal("promote.track-unrecorded", f"no signed lineage variant records "
                               f"{candidate}: its tracks cannot be compared"))  # fmt: skip
        why, tests = _problems(found, registry)
        out += [refusal("promote.track-incomparable", w) for w in why]
        limits = {k: Fraction(v) for k, v in policy["track_max_regression"].items()}
        for p, test in counted(tests, limits, Fraction(policy["alpha"])):
            out.append(
                refusal(
                    "promote.track-regression",
                    f"{p['variant'][:19]} "
                    f"{p['track']} changed {test['delta']} (interval "
                    f"{test['ci'][0]}..{test['ci'][1]}) against "
                    f"{test['against'][:19]}; max_regression "
                    f"{policy['track_max_regression'][p['track']]}",
                )
            )
    if strict:
        return out, []
    return [], [{"code": f"advisory:{r['code']}", "detail": r["detail"]} for r in out]


__all__ = ["check_policy", "counted", "findings"]
