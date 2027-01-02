"""The fixed input document a policy is evaluated over (0.74).

Assembled for one subject run from signed records only; a record counts when
its Ed25519 signature verifies and its ``signer`` names the key that signed.
Signers are annotated with their roles from the owner-pinned key roles
(:mod:`opentine._key_roles_pin`) and nothing else; a record signed by a pinned
``optimizer`` key is left out. Lists are sorted, so the same records give the
same document and the same input digest::

    {"subject": {"run", "status", "model", "steps"},
     "roles": "pinned" | "unpinned",
     "evals": [{"eval", "dataset", "item", "scorer_name", "score", "threshold",
                "passed", "signer", "roles", "pinned", "holdout"}],
     "holdouts": [NAME],                       # verified --holdout folders

An eval is a ``holdout`` eval when its ``dataset`` digest equals the dataset
digest a verified ``--holdout`` commitment records, signed by a pinned
``dataset`` key that is not an ``optimizer`` key (0.76; before, the digest
was compared with holdout names and never matched).
     "monitors": [{"monitor", "action", "score", "threshold", "enforced",
                   "mode", "signer", "roles"}],
     "oversight": {"decisions": [{"item", "decision", "signer", "roles"}],
                   "approvers": [FINGERPRINT]},  # distinct approve, approver role
     "lineage": {"variants": [{"variant", "parents", "loop", "signer", "roles"}]},
     "integrity": {"taints": N, "fail_codes": [CODE]},
     "budget": null | {"subject", "in_force", "decision", "over", "fail_codes"},
     "sandbox": [{"policy_digest", "signer", "roles"}],
     "containment": [{"category", "step", "signer", "roles"}],
     "params": {...}}                         # policy params, then --param values

A number that JSON cannot carry exactly (an integral value beyond 2**53 - 1)
becomes its decimal string.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine._policy_lang import number_ok
from opentine._utc import now_ms as _now_ms

MAX_LINEAGE = 1000
_INF = float("inf")


def _safe(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        if not number_ok(value):
            if isinstance(value, float) and (value != value or value in (_INF, -_INF)):
                return None
            return str(int(value))
        return value
    if isinstance(value, list):
        out = []
        for v in value:
            out.append(_safe(v))
        return out
    if isinstance(value, dict):
        mapped = {}
        for k, v in value.items():
            mapped[str(k)] = _safe(v)
        return mapped
    return str(value)


def _roles(store: Path) -> tuple[str, dict[str, list[str]]]:
    from opentine._key_roles import KeyRoleError
    from opentine._key_roles_pin import pinned

    try:
        found = pinned(store)
    except KeyRoleError:
        found = None
    by_key: dict[str, list[str]] = {}
    for role, keys in sorted((found or {}).items()):
        for key in keys or []:
            by_key.setdefault(key, []).append(role)
    return ("pinned" if found is not None else "unpinned"), by_key


def _evals(store: Path, run: str, eval_dirs: list[str], who: Any, digests: set[str]) -> list:
    from opentine.query.build import eval_files
    from opentine.query.rows import verdict_lines

    out = []
    dirs = sorted({Path(d).resolve().as_posix() for d in eval_dirs})
    for source, raw in sorted(eval_files(store, dirs).items()):
        for row in verdict_lines(source, raw):
            if row["run"] != run or not row["signed"] or who(row["signer"]) is None:
                continue
            roles = who(row["signer"])
            out.append({"eval": row["eval"], "dataset": row["dataset"], "item": row["item"],
                        "scorer_name": row["scorer"], "score": row["score"],
                        "threshold": row["threshold"], "passed": bool(row["passed"]),
                        "signer": row["signer"], "roles": roles,
                        "pinned": bool({"scorer", "eval"} & set(roles)),
                        "holdout": row["dataset"] in digests})  # fmt: skip
    return out


def _holdouts(folders: list[str], by_key: dict[str, list[str]]) -> tuple[list[str], set[str]]:
    """Names and recorded dataset digests of the verified, dataset-signed holdouts."""
    from opentine._holdout import load

    names, digests = set(), set()
    for folder in folders:
        try:
            found = load(Path(folder))
        except Exception:  # noqa: BLE001 - an unverifiable holdout is not a holdout
            continue
        roles = by_key.get(found["signer"], [])
        if "dataset" in roles and "optimizer" not in roles:
            names.add(found["claim"].get("holdout"))
            digests.add(found["claim"].get("dataset"))
    found = {d for d in digests if isinstance(d, str) and d.startswith("sha256:")}
    return sorted(n for n in names if isinstance(n, str)), found


def _budget(repo: Any, subject: str | None, now_ms: int) -> dict[str, Any] | None:
    if subject is None:
        return None
    from opentine._budget_status import status

    try:
        body = status(repo, subject, now_ms=now_ms)
    except Exception:  # noqa: BLE001 - an unreadable ledger is no policy in force (fail closed)
        return {"subject": subject, "in_force": False, "decision": "deny", "over": [],
                "fail_codes": ["budget.unreadable"]}  # fmt: skip
    return {"subject": subject, "in_force": body["policy"] is not None,
            "decision": body["decision"], "over": sorted(body["over"]),
            "fail_codes": sorted({f["code"] for f in body["findings"]
                                  if f["level"] == "fail"})}  # fmt: skip


def _about(row: dict[str, Any], run: str, label: Any) -> bool:
    """*row* decides ``promotion:LABEL:RUN`` for *run* (and *label*, when bound),
    and its anchor is that item's own anchor blob, as the oversight queue requires."""
    from opentine._oversight import anchor_oid_of, parse_item

    try:
        item = parse_item(row.get("item"))
    except (TypeError, ValueError):
        return False
    return (item.get("candidate") == run and row.get("anchor") == anchor_oid_of(row["item"])
            and (not isinstance(label, str) or item.get("label") == label))  # fmt: skip


def _latest(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Each signer's latest decision per item; at a tie the non-approval wins."""
    last: dict[tuple[str, str], dict[str, Any]] = {}
    for r in sorted(rows, key=lambda r: (str(r.get("decided_at")), r["decision"] != "approve")):
        last[(r["item"], r["signer"])] = r
    return list(last.values())


def _integrity(root: Path, run: str) -> dict[str, Any]:
    from opentine._integrity_run import LIST, check_run, taints

    found = taints(root, run)
    codes = {c for t in found for c in t.get("codes", []) if str(c).startswith("fail:")}
    if (root / LIST).is_file():
        codes |= {f["code"] for f in check_run(root, run)["findings"] if f["level"] == "fail"}
    return {"taints": len(found), "fail_codes": sorted(codes)}


def build(repo: Any, root: Path, run: str, *, eval_dirs: list[str] | None = None,
          holdouts: list[str] | None = None, budget: str | None = None,
          params: dict[str, Any] | None = None,
          now_ms: int | None = None) -> dict[str, Any]:  # fmt: skip
    """The input document for *run* (a ``run:`` id)."""
    from opentine.query.rows import fast_reader, object_rows

    store = Path(repo.path)
    status, by_key = _roles(store)

    def who(signer: Any) -> list[str] | None:  # roles; None when the signer is an optimizer
        roles = by_key.get(signer, []) if isinstance(signer, str) else []
        return None if "optimizer" in roles else roles

    read = fast_reader(repo)
    tables: dict[str, list[dict[str, Any]]] = {}
    for oid in sorted(repo.iter_oids()):
        if oid.startswith(("attestation:", "annotation:")) or oid == run:
            try:
                for name, rows in object_rows(repo, oid, read).items():
                    tables.setdefault(name, []).extend(rows)
            except Exception:  # noqa: BLE001 - an unreadable object contributes nothing
                continue
    run_row = (tables.get("runs") or [{}])[0]

    def mine(table: str, field: str, value: str) -> list[dict[str, Any]]:
        return [r for r in tables.get(table, []) if r.get(field) == value and r.get("signed")
                and who(r.get("signer")) is not None]  # fmt: skip

    names, digests = _holdouts(list(holdouts or []), by_key)
    label = (params or {}).get("label")
    decisions = [r for r in tables.get("oversight_decisions", []) if r.get("signed")
                 and who(r.get("signer")) is not None and _about(r, run, label)]  # fmt: skip
    approvers = sorted({r["signer"] for r in _latest(decisions) if r["decision"] == "approve"
                        and "approver" in (who(r["signer"]) or [])})  # fmt: skip
    from opentine.query.build import _lineage_files
    from opentine.query.rows import lineage_rows

    lin = lineage_rows(_lineage_files(store))
    parents: dict[str, list[str]] = {}
    for edge in lin["lineage_edges"]:
        parents.setdefault(edge["oid"], []).append(edge["parent"])
    variants = [{"variant": v["variant"], "parents": sorted(parents.get(v["oid"], [])),
                 "loop": v["loop"], "signer": v["signer"], "roles": who(v["signer"])}
                for v in lin["lineage_variants"]
                if v["signed"] and who(v["signer"]) is not None][:MAX_LINEAGE]  # fmt: skip
    doc = {
        "subject": {"run": run, "status": run_row.get("status"), "model": run_row.get("model"),
                    "steps": run_row.get("steps", 0)},
        "roles": status,
        "evals": _evals(store, run, list(eval_dirs or []), who, digests),
        "holdouts": names,
        "monitors": [{k: r[k] for k in ("monitor", "action", "score", "threshold", "mode",
                                        "signer")} | {"enforced": bool(r["enforced"]),
                                                      "roles": who(r["signer"])}
                     for r in mine("monitor_verdicts", "target", run)],
        "oversight": {"decisions": [{"item": r["item"], "decision": r["decision"],
                                     "signer": r["signer"], "roles": who(r["signer"])}
                                    for r in decisions], "approvers": approvers},
        "lineage": {"variants": variants},
        "integrity": _integrity(root, run),
        "budget": _budget(repo, budget, _now_ms() if now_ms is None
                          else now_ms),
        "sandbox": [{"policy_digest": r["policy_digest"], "signer": r["signer"],
                     "roles": who(r["signer"])} for r in mine("sandbox_policies", "target", run)],
        "containment": [{"category": r["category"], "step": r["step"], "signer": r["signer"],
                         "roles": who(r["signer"])}
                        for r in mine("containment_findings", "target", run)],
        "params": dict(params or {}),
    }  # fmt: skip
    return _safe(doc)


__all__ = ["build"]
