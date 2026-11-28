"""What a dataset carries (0.92): taints, the self-generated mark and provenance.

:func:`status` computes, for one dataset (its digest and item fingerprints,
:mod:`opentine._data_fingerprint`), from every signed record of
:mod:`opentine._data_lineage` and the curation taint filter
(:mod:`opentine._dataset_taint`):

**Taint** is sticky. A dataset is tainted when

* a taint names its digest, or a run among the producing runs of a
  derivation of it (a dataset taint record on the run, or any curation taint
  source of the run), or the external source it was imported from;
* any input of any derivation of it is tainted (subset, re-encode, mix);
* it holds an item (by either fingerprint) of a dataset that is tainted
  *directly* (the first bullet). Content is matched, not records, so a
  re-encoding nobody recorded keeps the taint; and a taint on a mix also marks
  every dataset that holds one of its items (a taint only refuses).

**Self-generated** data: a dataset made by ``generate`` (from producing runs),
derived from one, or holding any item of one. The mark lists the producing
runs; a derivation that claims ``self_generated: false`` does not clear it.

**Provenance** is ``verified`` when a derivation of the digest is signed by a
pinned ``curator`` key, ``recorded`` when only other keys recorded one, and
``unknown`` with no derivation at all.
"""

from __future__ import annotations

from typing import Any

from opentine import _data_lineage as dl


def _graph(repo: Any, pending: dict[str, Any] | None) -> dict[str, Any]:
    from opentine._dataset_taint import tainted

    rows = dl.scan(repo)
    derivs = [r["claim"] | {"_signer": r["signer"]} for r in rows[dl.DERIVATION]]
    if pending is not None:
        derivs.append(pending | {"_signer": None})
    taints = [r["claim"] | {"_oid": r["oid"]} for r in rows[dl.TAINT]]
    runs = {t["source"]["id"]: [f"taint {t['_oid']}"] for t in taints
            if t["source"].get("kind") == "run"}  # fmt: skip
    for run, why in tainted(repo).items():
        runs.setdefault(run, []).extend(why)
    return {"derivs": derivs, "taints": taints, "runs": runs, "audits": rows[dl.AUDIT]}


def _direct(g: dict[str, Any], digest: str, derivs: list[dict[str, Any]]) -> list[str]:
    why = [f"taint {t['_oid']}" for t in g["taints"]
           if t["source"].get("digest") == digest]  # fmt: skip
    uris = {dl.normal_uri(d["source"]) for d in derivs if isinstance(d.get("source"), str)}
    why += [f"taint {t['_oid']} (source)" for t in g["taints"]
            if t["source"].get("kind") == "external"
            and dl.normal_uri(t["source"]["uri"]) in uris]  # fmt: skip
    for d in derivs:
        for run in d.get("producing_runs") or []:
            why += [f"run {run}: {w}" for w in g["runs"].get(run, [])]
    return sorted(set(why))


def _tainted_items(
    n: str,
    ins: set[str],
    prints: dict[str, set[str]],
    tfps: dict[str, set[str]],
    out: dict[str, Any],
) -> set[str]:
    """The items of *n* that came from a tainted input: those the input's tainted items
    name, and, when a tainted input's items are unknown, every item no input explains."""
    bad = {i for i in ins if out[i]["taint"]}
    found = prints[n] & set().union(*(tfps.get(i, set()) for i in bad))
    if any(not prints[i] for i in bad):
        found |= prints[n] - set().union(*(prints[i] for i in ins))
    return found


def closure(g: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """``{digest: {"taint": [...], "self_generated": [run], "via": [...]}}`` to a fixpoint."""
    by_out: dict[str, list[dict[str, Any]]] = {}
    for d in g["derivs"]:
        by_out.setdefault(d["output"], []).append(d)
    names = set(by_out) | {i for d in g["derivs"] for i in d["inputs"]}
    names |= {t["source"]["digest"] for t in g["taints"] if "digest" in t["source"]}
    prints = {n: {fp for d in by_out.get(n, []) for fp in d.get("fingerprints") or []}
              for n in names}  # fmt: skip
    for t in g["taints"]:  # a taint made from the file carries its items
        if "digest" in t["source"] and isinstance(t.get("fingerprints"), list):
            prints[t["source"]["digest"]] |= {f for f in t["fingerprints"] if isinstance(f, str)}
    out = {n: {"taint": set(_direct(g, n, by_out.get(n, []))), "self_generated": set(),
               "via": set()} for n in names}  # fmt: skip
    origin_taint = {n for n, m in out.items() if m["taint"]}
    gen: dict[str, set[str]] = {}
    for n, ds in by_out.items():
        runs = {r for d in ds for r in d.get("producing_runs") or []}
        if runs:
            gen[n] = runs
            out[n]["self_generated"] |= runs
    tfps = {n: set(prints[n]) for n in origin_taint}  # fingerprints of tainted items
    for n in names:  # content: holding an item of a generated dataset
        srcs = {o for o in gen if o != n and prints[n] & prints[o]}
        for src in srcs:
            out[n]["self_generated"] |= gen[src]
            out[n]["via"].add(f"content of {src}")
    changed = True
    while changed:  # content and derivation inputs, to a fixpoint (monotone, so it ends)
        changed = False
        for n in names:
            for src in sorted(o for o, fps in tfps.items() if o != n and prints[n] & fps):
                why = f"content of tainted {src}"
                if why not in out[n]["taint"]:
                    out[n]["taint"].add(why)
                    changed = True
        for n, ds in by_out.items():
            ins = {i for d in ds for i in d["inputs"]}
            for i in ins:
                m, src = out[n], out[i]
                add_t = {f"input {i}"} if src["taint"] and f"input {i}" not in m["taint"] else set()
                add_g = src["self_generated"] - m["self_generated"]
                if add_t or add_g:
                    m["taint"] |= add_t
                    m["self_generated"] |= add_g
                    m["via"] |= {f"input {i}"} if add_g else set()
                    changed = True
            new = _tainted_items(n, ins, prints, tfps, out) - tfps.get(n, set())
            if new:
                tfps.setdefault(n, set()).update(new)
                changed = True
    return {n: {k: sorted(v) for k, v in m.items()} for n, m in out.items()}


def status(repo: Any, described: dict[str, Any], *,
           pending: dict[str, Any] | None = None) -> dict[str, Any]:  # fmt: skip
    """Taint, self-generated mark, audits and provenance of the dataset *described*."""
    from opentine._containment_records import role_state

    g = _graph(repo, pending)
    digest = described["digest"]
    if not any(d["output"] == digest for d in g["derivs"]):  # an unrecorded file: by content
        g["derivs"].append({"op": "unrecorded", "inputs": [], "output": digest,
                            "fingerprints": described.get("fingerprints") or [],
                            "producing_runs": [], "_signer": None})  # fmt: skip
    found = closure(g)[digest]
    mine = [d for d in g["derivs"] if d["output"] == digest and d["op"] != "unrecorded"]
    signers = {d["_signer"] for d in mine if d["_signer"]}
    if any(role_state(repo, s, "curator") == "verified" for s in signers):
        provenance = "verified"
    else:
        provenance = "recorded" if signers else "unknown"
    audits = []
    for row in g["audits"]:
        if row["claim"].get("dataset") == digest:
            why = dl.audit_holds(repo, row)
            audits.append({"record": row["oid"], "verdict": row["claim"].get("verdict"),
                           "counts": why is None, "why": why})  # fmt: skip
    return {"digest": digest, "count": described.get("count"), "provenance": provenance,
            "derivations": len(mine), "tainted": bool(found["taint"]), "taint": found["taint"],
            "self_generated": {"marked": bool(found["self_generated"]),
                               "runs": found["self_generated"], "via": found["via"]},
            "audits": audits}  # fmt: skip


__all__ = ["closure", "status"]
