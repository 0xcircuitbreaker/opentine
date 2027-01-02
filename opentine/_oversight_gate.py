"""The k-of-n oversight gate (0.64): tally decisions and refuse promotions.

The queue view of the same tallies is :mod:`opentine._oversight_queue`.

:func:`tally` judges one item's decisions against the pinned policy. A decision
counts only when it is signed (Ed25519), its signer is in the tier's
``approvers`` *and* holds the pinned ``approver`` role, and the signer holds no
``optimizer``, ``monitor`` or ``scorer`` role. A signer's newest decision
replaces its earlier ones, and so do keys the pinned policy gives one person
(``[humans]``). A ``human`` a decision declares is its signer's own word: it can
only merge approvals, so that two keys count once. It never touches another
signer's decision, and an approval declaring a name ``[humans]`` gives to other
keys does not count (``human-mismatch``). A promotion decision is bound to the
label's holder and history length; a move since makes it stale.

``promote`` refusals (none when no policy routes the candidate):

* ``promote.oversight-rejected`` -- a counted approver's newest decision is reject;
* ``promote.oversight-key-separation`` -- short of k, and an approval was signed
  by an optimizer, monitor or scorer key (it never counts);
* ``promote.oversight-stale`` -- short of k, and approvals are bound to another
  candidate, holder or sequence;
* ``promote.oversight-corrupt`` -- a held decision or an annotation object
  cannot be read (it may be a rejection, so the gate fails closed);
* ``promote.oversight-insufficient`` -- fewer than k distinct approvers in a
  routed tier, or the policy is unpinned (it grants nothing).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine import _oversight, _oversight_policy

BIND_KEYS = ("label", "candidate", "previous", "sequence")


def _person(policy: dict[str, Any], row: dict[str, Any]) -> str:
    """Whose decision *row* is, by the pinned ``[humans]`` table or else its key."""
    person = policy["humans"].get(row["signer"])
    return f"human:{person}" if person else row["signer"]


def _declared(policy: dict[str, Any], row: dict[str, Any]) -> str | None:
    """The name *row* declares for a key ``[humans]`` does not list."""
    said = row.get("human")
    return (
        said if said and isinstance(said, str) and row["signer"] not in policy["humans"] else None
    )


def _why_not(row: dict[str, Any], state: dict[str, Any], bind: dict | None) -> str | None:
    held = state["roles"]
    if not row["signed"]:
        return "unsigned"
    if row["signer"] in _oversight_policy.banned(held):
        return "key-separation"
    if bind is not None:
        said = row["bind"] if isinstance(row["bind"], dict) else {}
        if any(said.get(k) != bind.get(k) for k in BIND_KEYS):
            return "stale"
    if state["status"] != "pinned":
        return "policy-unpinned"
    if state["role_status"] != "pinned" or row["signer"] not in held.get("approver", []):
        return "not-an-approver"
    return None


def tally(state: dict[str, Any], tiers: list[str], rows: list[dict[str, Any]],
          bind: dict | None = None) -> dict[str, Any]:  # fmt: skip
    """``{"tiers", "state", "approvers", "rejected_by", "uncounted"}`` for one item."""
    from opentine._key_lifecycle_verify import refused, windows

    held = windows()
    policy = state["policy"]
    counted: list[dict[str, Any]] = []
    uncounted = []
    for row in rows:
        if row["decision"] == "request":
            continue
        why = _why_not(row, state, bind)
        taken = _declared(policy, row) in set(policy["humans"].values())
        if why is None and row["decision"] == "approve":  # a rejection counts all the same
            gone = row["signer"] in state["revoked"] or refused(
                held.judge(row["signer"], claimed=row.get("decided_at")))  # fmt: skip
            why = "human-mismatch" if taken else "key-withdrawn" if gone else None
        if why is not None:
            uncounted.append({"decision": row["id"], "signer": row["signer"], "why": why})
            continue
        counted.append(row)
    newest = {_person(policy, row): row for row in counted}
    out_tiers, rejected = [], set()
    for name in tiers:
        tier = policy["tiers"][name]
        voters = {_person(policy, r): r for r in counted if r["signer"] in tier["approvers"]}
        rejected |= {p for p, r in voters.items() if r["decision"] == "reject"}
        yes = sorted({f"human:{said}" if (said := _declared(policy, r)) else p
                      for p, r in voters.items()
                      if r["decision"] == newest[p]["decision"] == "approve"})  # fmt: skip
        out_tiers.append({"tier": name, "k": tier["k"], "n": len(tier["approvers"]),
                          "approvals": len(yes), "approvers": yes})  # fmt: skip
    if not tiers:
        verdict = "unrouted"
    elif rejected:
        verdict = "rejected"
    elif all(t["approvals"] >= t["k"] for t in out_tiers):
        verdict = "approved"
    else:
        verdict = "pending"
    return {"tiers": out_tiers, "state": verdict, "rejected_by": sorted(rejected),
            "uncounted": uncounted}  # fmt: skip


def _store(repo_path: Path | None) -> Any:
    from opentine.repo import Repo

    try:
        return Repo.open(repo_path) if repo_path is not None else None
    except (OSError, ValueError):  # no repository: no oversight policy
        return None


def promote_refusals(repo_path: Path | None, candidate: str, label: str, *,
                     previous: str | None, sequence: int,
                     evals: Path | None = None) -> list[dict[str, str]]:  # fmt: skip
    """The oversight refusals for moving *label* to *candidate* (none when unrouted)."""
    from opentine.promotion.checks import refusal

    repo = _store(repo_path)
    if repo is None:
        return []
    broken = _oversight.corrupt_ids(repo)
    if broken:  # C5: an unreadable decision may be a rejection; never read it as absent
        why = f"{len(broken)} oversight decision(s) cannot be read: {broken[0]}"
        return [refusal("promote.oversight-corrupt", why)]
    try:
        state = _oversight_policy.load(repo.path)
    except _oversight_policy.OversightError as exc:
        return [refusal("promote.oversight-insufficient", f"oversight policy: {exc}")]
    if state["policy"] is None:
        if _oversight.by_objects(repo):  # held decisions exist: the policy was removed
            return [refusal("promote.oversight-insufficient",
                            "oversight decisions exist; .tine/oversight.toml is gone")]  # fmt: skip
        if state.get("floors"):  # the owner pinned tier floors: the policy must be there
            return [refusal("promote.oversight-insufficient",
                            "floors are pinned; .tine/oversight.toml is gone")]  # fmt: skip
        return []
    info = {"source": "promotion", "label": label,
            "metrics": _oversight_policy.eval_metrics(evals)}  # fmt: skip
    tiers = _oversight_policy.route(state["policy"], info)
    pinned = "promotion" in state.get("pinned_routes", []) or state.get("pinned_digest")
    if state["status"] != "pinned" and pinned:
        # 0.85: the owner pinned the promotion route or the policy bytes; an unpinned
        # file (an older signed copy, say) grants nothing
        return [refusal("promote.oversight-insufficient", state["why"])]
    if not tiers:
        return []
    item = _oversight.promotion_item(label, candidate)
    # The gate reads the objects, not the holds file: editing that file hides nothing.
    rows = _oversight.by_objects(repo).get(item, [])
    bind = {"label": label, "candidate": candidate, "previous": previous, "sequence": sequence}
    result = tally(state, tiers, rows, bind)
    if result["state"] == "rejected":
        return [refusal("promote.oversight-rejected",
                        f"{item} rejected by {', '.join(result['rejected_by'])}")]  # fmt: skip
    if result["state"] == "approved":
        return []
    short = "; ".join(f"tier {t['tier']}: {t['approvals']} of {t['k']} distinct approvers"
                      for t in result["tiers"] if t["approvals"] < t["k"])  # fmt: skip
    whys = {u["why"] for u in result["uncounted"]}
    if state["status"] != "pinned":
        return [refusal("promote.oversight-insufficient", f"{short}; {state['why']}")]
    for why, code in (("key-separation", "promote.oversight-key-separation"),
                      ("stale", "promote.oversight-stale")):  # fmt: skip
        if why in whys:
            n = sum(u["why"] == why for u in result["uncounted"])
            return [refusal(code, f"{short}; {n} decision(s) do not count: {why}")]
    return [refusal("promote.oversight-insufficient", short)]


__all__ = ["promote_refusals", "tally"]
