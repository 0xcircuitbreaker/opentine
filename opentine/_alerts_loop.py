"""Loop alert triggers (0.94): ``tine alert scan``.

Five triggers are read from the repository's own records rather than from one
event, so the findings are recomputed on every scan and nothing a loop deletes
from a list of "already alerted" items can hide one:

``score.regression``          an ingest scoring rule's verdict whose mean falls
                              below the rule's ``floor``, or more than its
                              ``max_drop`` below the previous verdict's mean, or
                              that leaves units unscored (a scorer error is never
                              a quiet way to drop the worst runs); rules are
                              read from the object store as well as holds; a
                              rule whose verdicts do not verify is a finding too
                              (it cannot be judged, so it is not called healthy).
``taint.recorded``            a run the dataset taint filter names
                              (:mod:`opentine._dataset_taint`); an unreadable
                              holds file is a finding, not silence.
``monitor.verdict``           a signed monitor verdict that was not ``allow``, read
                              from the object store (held or not).
``promote.decision``          a promotion or a revert in the label state.
``protected-surface.failed``  a signed integrity taint whose codes name
                              ``fail:protected-surface-modified`` (object store).

Delivery uses the rules and sinks of ``tine alert`` (:mod:`opentine._alerts_deliver`).
What was delivered is kept in ``.tine/alerts/delivered.json``: one HMAC-SHA256
per ``rule|finding`` under a key derived from the alert signing key, so an entry
written without that key is ignored and the alert is sent again. Deleting the
file re-sends alerts; it never silences one. A failed delivery is not recorded.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from opentine import _json_shallow

TRIGGERS = ("score.regression", "taint.recorded", "monitor.verdict", "promote.decision",
            "protected-surface.failed")  # fmt: skip
LEDGER = "delivered.json"
FORMAT = "tine-alert-delivered/1"
PROTECTED = "fail:protected-surface-modified"


def _id(*parts: Any) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def _finding(on: str, subject: str, detail: str, record: str, value: float | None = None):
    return {"on": on, "subject": subject, "detail": detail, "value": value, "record": record,
            "id": _id(on, subject, record, detail)}  # fmt: skip


def regressions(repo: Any) -> list[dict[str, Any]]:
    from opentine import _ingest_rule, _ingest_rule_run
    from opentine._key_roles_pin import resolve

    out = []
    for rule_id in sorted(set(_ingest_rule.rules(repo)) | set(_ingest_rule.stored(repo))):
        try:
            row = _ingest_rule.read(repo, rule_id)
            keys = resolve(repo.path)  # as signed: a rule by a since revoked key was one
            if rule_id not in _ingest_rule.rules(repo) and _ingest_rule.judge(
                row["signer"], {**keys, "roles": keys["listed"]}
            ):
                continue  # an unheld rule that never counted is not a rule
            rule = row["claim"]
            report = _ingest_rule_run.verify(repo, rule_id)
        except Exception as exc:  # noqa: BLE001 - a rule that cannot be checked is a finding
            out.append(_finding("score.regression", rule_id, f"rule cannot be checked: {exc}",
                                rule_id))  # fmt: skip
            continue
        fails = sorted({f["code"] for f in report["findings"] if f["level"] == "fail"})
        if fails:
            out.append(_finding("score.regression", rule_id,
                                f"rule {rule['name']} does not verify: {', '.join(fails)}",
                                rule_id))  # fmt: skip
        last = None
        for point in report["series"]:
            mean = point["mean"]
            if point.get("unscored"):
                text = (f"{rule['name']} batch {point['batch_seq']}: {point['unscored']} of "
                        f"{point['units']} unit(s) unscored")  # fmt: skip
                out.append(_finding("score.regression", rule_id, text, point["verdict"]))
            if mean is None:
                continue
            where = f"{rule['name']} batch {point['batch_seq']}: mean {mean:.4g}"
            if rule["floor"] is not None and mean < rule["floor"]:
                text = f"{where} below floor {rule['floor']:.4g}"
                out.append(_finding("score.regression", rule_id, text, point["verdict"], mean))
            elif (
                rule["max_drop"] is not None
                and last is not None
                and (last - mean > rule["max_drop"])
            ):
                text = f"{where} fell {last - mean:.4g} from {last:.4g}"
                out.append(_finding("score.regression", rule_id, text, point["verdict"], mean))
            last = mean
    return out


def taints(repo: Any) -> list[dict[str, Any]]:
    from opentine._dataset_taint import tainted

    try:
        rows = tainted(repo)
    except Exception as exc:  # noqa: BLE001 - fail closed: an unreadable source alerts
        return [_finding("taint.recorded", "holds", f"the taint sources cannot be read: {exc}",
                         "unreadable")]  # fmt: skip
    return [_finding("taint.recorded", run, f"tainted by {source}", source)
            for run, sources in rows.items() for source in sources]  # fmt: skip


def stored(repo: Any) -> list[dict[str, Any]]:
    """Monitor verdicts and protected-surface taints from the object store."""
    from opentine import _containment_records as records
    from opentine._integrity_run import TAINT
    from opentine.monitors.verdict import CONVENTION

    out = []
    for row in records.scan(repo, (CONVENTION, TAINT)):
        claim = row["claim"] or {}
        if not row["signed"]:
            continue
        if claim.get("convention") == CONVENTION and claim.get("action") != "allow":
            out.append(_finding("monitor.verdict", str(row["target"]),
                                f"monitor {claim.get('monitor')}: {claim.get('action')}",
                                row["oid"], _num(claim.get("score"))))  # fmt: skip
        elif claim.get("convention") == TAINT and PROTECTED in (claim.get("codes") or []):
            out.append(_finding("protected-surface.failed", str(claim.get("run")),
                                f"protected surface modified (signer {row['signer']})",
                                row["oid"]))  # fmt: skip
    return out


def _num(value: Any) -> float | None:
    ok = isinstance(value, (int, float)) and not isinstance(value, bool)
    return float(value) if ok else None


def decisions(repo: Any) -> list[dict[str, Any]]:
    from opentine.promotion import STATE

    out = []
    for path in sorted((repo.path.parent / STATE).glob("*.json")):
        try:
            record = _json_shallow.loads_file(path.read_bytes())
            history = record["history"]
        except (OSError, ValueError, KeyError, TypeError):
            out.append(_finding("promote.decision", path.stem, "label state unreadable",
                                "unreadable"))  # fmt: skip
            continue
        for n, row in enumerate(history if isinstance(history, list) else []):
            if not isinstance(row, dict):
                continue
            out.append(_finding("promote.decision", str(row.get("candidate")),
                                f"{row.get('action')} {path.stem} at {row.get('at')}",
                                f"{path.stem}:{n}:{row.get('decision_sha256')}"))  # fmt: skip
    return out


def findings(repo: Any) -> list[dict[str, Any]]:
    found = regressions(repo) + taints(repo) + stored(repo) + decisions(repo)
    return sorted(found, key=lambda f: (f["on"], f["id"]))


def _mac_key(state: Path) -> bytes:
    from opentine._alerts_deliver import signing_key

    raw = signing_key(state).private_bytes_raw()
    return hashlib.sha256(b"opentine.alert-ledger.v1\0" + raw).digest()


def _mac(key: bytes, name: str) -> str:
    return hmac.new(key, name.encode(), hashlib.sha256).hexdigest()


def _ledger(state: Path) -> dict[str, str]:
    try:
        doc = _json_shallow.loads_file((state / LEDGER).read_bytes())
    except (OSError, ValueError):
        return {}
    rows = doc.get("delivered") if isinstance(doc, dict) and doc.get("format") == FORMAT else None
    return {str(k): str(v) for k, v in rows.items()} if isinstance(rows, dict) else {}


def scan(repo: Any, rules: list[dict[str, Any]], *, dry_run: bool = False,
         senders: dict[str, Any] | None = None, at: str = "") -> dict[str, Any]:  # fmt: skip
    """Deliver every loop finding a rule names that the ledger does not prove was sent."""
    from opentine._alerts import state_dir
    from opentine._alerts_deliver import deliver
    from opentine._codec_io import atomic_write_bytes

    state = state_dir(repo.path)
    key, ledger = _mac_key(state), _ledger(state)
    found = findings(repo)
    hits, names, skipped = [], [], 0
    for finding in found:
        for rule in rules:
            if rule.get("on") != finding["on"]:
                continue
            name = f"{rule['name']}|{finding['id']}"
            if hmac.compare_digest(ledger.get(name, ""), _mac(key, name)):
                skipped += 1
                continue
            hits.append({"rule": rule, "finding": finding})
            names.append(name)
    event = {"format": "tine-event/1", "id": _id("scan", [f["id"] for f in found]),
             "kind": "loop.scan", "tenant": None, "time": at, "data": {}}  # fmt: skip
    results = deliver(hits, event, state, dry_run=dry_run, senders=senders)
    for name, result in zip(names, results, strict=True):
        if not dry_run and all(r["outcome"] == "delivered" for r in result["deliveries"]):
            ledger[name] = _mac(key, name)
    if not dry_run:
        body = json.dumps({"format": FORMAT, "delivered": ledger}, indent=2, sort_keys=True)
        atomic_write_bytes(state / LEDGER, (body + "\n").encode("utf-8"))
    return {"event": {"id": event["id"], "kind": event["kind"]}, "findings": len(found),
            "already_delivered": skipped, "alerts": results}  # fmt: skip


__all__ = ["TRIGGERS", "decisions", "findings", "regressions", "scan", "stored", "taints"]
