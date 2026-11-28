"""Feedback on runs as signed claims with an identity class (0.94).

``tine feedback RUN --rating N`` and ``tine feedback import`` sign an
**attestation** on the rated run (no new object kind) whose claim follows
``opentine.feedback/1``, held under a ``dataset-record:feedback:`` row::

    {"convention": "opentine.feedback/1", "run": RUN, "rating": 1..5, "note": T,
     "class": "end-user" | "operator" | "agent", "submitter": ID,
     "intake": null | {"grant", "agent", "tenant", "intake_sha256", "received_at"},
     "signer": FP, "at": T}

The class is recomputed by every reader, never taken from the claim:

``operator``  the signer holds a pinned ``reviewer`` or ``approver`` role in the
              owner-pinned trust bundle and is not an ``optimizer`` key;
``end-user``  the claim's ``intake`` names a ``feedback`` serve token (its id, as
              ``grant``; the submitter is ``grant:ID``) whose row ``tine
              feedback import`` checked against the server's token store, and
              the importing signer is such an operator key;
``agent``     anything else, the optimizer's own keys included.

Agent-class feedback is listed but never counts: :func:`counted` (what issue
records from feedback and any promotion-facing reader use) skips it. One
submitter (the signing key, or the serve token for end-user rows) counts once
per run: a later record, a replay or a duplicate is refused on write and not
counted on read (the earliest by ``at``, then record id, counts).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine import _containment_records as records
from opentine.remote._feedback_http import MAX_NOTE, RATINGS, RUN_RE

CLAIM = "opentine.feedback/1"
HOLD = "dataset-record:feedback:"
CLASSES = ("end-user", "operator", "agent")
OPERATOR_ROLES = ("reviewer", "approver")


def is_operator(repo: Any, signer: Any) -> bool:
    return any(records.role_state(repo, signer, r) == "verified" for r in OPERATOR_ROLES)


def _check(run: str, rating: Any, note: str) -> None:
    if not (isinstance(run, str) and RUN_RE.fullmatch(run)):
        raise ValueError("feedback is bound to a run:sha256: oid")
    if type(rating) is not int or rating not in RATINGS:
        raise ValueError("a rating is an integer from 1 to 5")
    if not isinstance(note, str) or len(note) > MAX_NOTE:
        raise ValueError(f"a note is at most {MAX_NOTE} characters")


def _exists(repo: Any, run: str) -> None:
    try:
        repo.load_run(run)
    except (KeyError, OSError, ValueError) as exc:
        raise ValueError(f"no run {run} in this repository: {exc}") from None


def _submitted(repo: Any, run: str, submitter: str) -> bool:
    return any(r["run"] == run and r["submitter"] == submitter and r["signed"]
               for r in feedback(repo))  # fmt: skip


def sign(repo: Any, run: str, rating: int, key: Any, at: str, note: str = "") -> dict[str, Any]:
    """Sign one rating by the key's own identity (operator or agent)."""
    _check(run, rating, note)
    _exists(repo, run)
    signer = records.fingerprint(key)
    if _submitted(repo, run, signer):
        raise ValueError(f"feedback.duplicate: {signer} already rated {run}")
    kind = "operator" if is_operator(repo, signer) else "agent"
    claim = {"convention": CLAIM, "run": run, "rating": rating, "note": note, "class": kind,
             "submitter": signer, "intake": None, "signer": signer, "at": at}  # fmt: skip
    oid = records.record(repo, run, claim, key, f"{HOLD}{run[11:27]}:{signer[7:23]}:{at}")
    return {"record": oid, "run": run, "rating": rating, "class": kind, "counts": kind != "agent"}


def import_rows(repo: Any, serve_root: Path, tenant: str, key: Any,
                at: str) -> dict[str, Any]:  # fmt: skip
    """Sign the end-user rows a ``tine serve`` root holds for *tenant*.

    Each row's token must be a ``feedback`` token of that tenant in the root's
    token store; the importing key must be a pinned operator key."""
    import hashlib

    from opentine.kernel import canonical_json
    from opentine.remote._feedback_http import rows
    from opentine.remote._token_store import TokenStore

    signer = records.fingerprint(key)
    if not is_operator(repo, signer):
        raise PermissionError("refusing: end-user feedback is imported by a pinned reviewer or "
                              "approver key that is not an optimizer key")  # fmt: skip
    if not (Path(serve_root) / "auth.sqlite3").is_file():
        raise ValueError(f"{serve_root} holds no token store: not a tine serve root")
    store = TokenStore.at(serve_root)
    out: dict[str, list] = {"imported": [], "refused": []}
    for found in rows(Path(serve_root) / "objects", tenant):
        row = found["row"]
        name, token = found["name"], row.get("token") if isinstance(row, dict) else None
        try:
            if not isinstance(row, dict) or set(row) != {
                "run",
                "rating",
                "note",
                "token",
                "agent",
                "tenant",
                "received_at",
            }:
                raise ValueError("malformed row")
            _check(row["run"], row["rating"], row["note"])
            try:
                minted = store.get(str(token))
            except KeyError:
                raise ValueError(f"token {token} is not in the token store") from None
            if minted.get("role") != "feedback" or minted.get("tenant") != tenant:
                raise ValueError(f"token {token} is not a feedback token of {tenant}")
            if row["tenant"] != tenant:
                raise ValueError("the row names another tenant")
            submitter = f"grant:{token}"
            if _submitted(repo, row["run"], submitter):
                raise ValueError(f"feedback.duplicate: {submitter} already rated {row['run']}")
            _exists(repo, row["run"])
        except ValueError as exc:
            out["refused"].append({"row": name, "detail": str(exc)})
            continue
        intake = hashlib.sha256(canonical_json(row)).hexdigest()
        claim = {"convention": CLAIM, "run": row["run"], "rating": row["rating"],
                 "note": row["note"], "class": "end-user", "submitter": submitter,
                 "intake": {"grant": token, "agent": row["agent"], "tenant": tenant,
                           "intake_sha256": intake, "received_at": row["received_at"]},
                 "signer": signer, "at": at}  # fmt: skip
        oid = records.record(repo, row["run"], claim, key, f"{HOLD}{intake[:32]}")
        out["imported"].append({"record": oid, "run": row["run"], "rating": row["rating"],
                                "class": "end-user", "counts": True})  # fmt: skip
    return out


def _class(repo: Any, row: dict[str, Any], operator: bool) -> str:
    c = row["claim"]
    got = c.get("intake")
    grant = got.get("grant") if isinstance(got, dict) else None
    if (c.get("class") == "end-user" and operator and isinstance(grant, str)
            and c.get("submitter") == f"grant:{grant}"
            and isinstance(got.get("intake_sha256"), str)):  # fmt: skip
        return "end-user"
    if c.get("class") == "operator" and operator and c.get("submitter") == row["signer"]:
        return "operator"
    return "agent"


def feedback(repo: Any, run: str | None = None) -> list[dict[str, Any]]:
    """Every feedback record (held or not), each with its recomputed class and ``counts``."""
    out, seen = [], set()
    scanned = records.scan(repo, (CLAIM,))
    scanned.sort(key=lambda r: (str((r["claim"] or {}).get("at")), r["oid"]))
    for row in scanned:
        c = row["claim"]
        ok = (isinstance(c.get("run"), str) and type(c.get("rating")) is int
              and c["rating"] in RATINGS and isinstance(c.get("submitter"), str))  # fmt: skip
        signed = ok and row["signed"] and c.get("signer") == row["signer"]
        kind = _class(repo, row, signed and is_operator(repo, row["signer"])) if ok else "agent"
        pair = (c.get("run"), c.get("submitter"))
        counts = bool(signed and kind != "agent" and pair not in seen)
        if signed and kind != "agent":
            seen.add(pair)
        if run is None or c.get("run") == run:
            out.append({"record": row["oid"], "run": c.get("run"), "rating": c.get("rating"),
                        "class": kind, "claimed_class": c.get("class"),
                        "submitter": c.get("submitter"), "signer": row["signer"],
                        "signed": bool(signed), "counts": counts, "at": c.get("at")})  # fmt: skip
    return out


def counted(repo: Any, run: str | None = None) -> list[dict[str, Any]]:
    """The feedback that counts: signed, end-user or operator, once per submitter and run."""
    return [r for r in feedback(repo, run) if r["counts"]]


def summary(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per run: counted ratings, their mean (a decimal string) and the agent rows left out."""
    from decimal import Decimal

    by: dict[str, dict[str, Any]] = {}
    for r in rows:
        if not isinstance(r["run"], str):
            continue
        s = by.setdefault(r["run"], {"run": r["run"], "counted": 0, "ignored": 0, "sum": 0})
        if r["counts"]:
            s["counted"] += 1
            s["sum"] += r["rating"]
        else:
            s["ignored"] += 1
    out = []
    for s in sorted(by.values(), key=lambda s: s["run"]):
        mean = str(Decimal(s["sum"]) / Decimal(s["counted"])) if s["counted"] else None
        out.append({"run": s["run"], "counted": s["counted"], "ignored": s["ignored"],
                    "mean": mean})  # fmt: skip
    return out


__all__ = ["CLAIM", "CLASSES", "HOLD", "OPERATOR_ROLES", "counted", "feedback", "import_rows",
           "is_operator", "sign", "summary"]  # fmt: skip
