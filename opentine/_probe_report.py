"""The probe answer rate of an eval, and the promote check (0.92).

:func:`evaluate` judges one eval folder against the probe commitment of its
dataset (the commitment whose ``mixed`` digest every verdict names). Probe ids
follow from the revealed seed and ``N`` alone (:func:`opentine._probe_set.layout`),
so no item file is trusted. Findings (command-level codes):

``probe.invalid``     the eval does not verify, mixes datasets, or the commitment
                      or reveal is unsigned, by a key without a pinned auditor or
                      policy role, not in the op log, or does not open, or its
                      seed was revealed for another commitment before this one was
                      logged (only the first reveal in the op log binds evals);
``probe.unrevealed``  no reveal yet;
``probe.reveal-early`` the reveal does not name the eval (an eval run after the
                      reveal, whatever its verdicts claim), was logged or dated
                      before a verdict, or a verdict is dated before the commitment;
``probe.unscored``    a probe has no verdict (an eval that skips probes);
``probe.passed``      a probe passed: the candidate matched an impossible answer.

The answer rate is probes passed over probes scored, with a 95% Wilson interval.
:func:`findings` is the ``tine promote`` check: required (refusals
``promote.probe-*``) under the rsi profile or the pinned ``data.probes`` rule,
``advisory:promote.probe-*`` otherwise. Only the pinned rule makes an eval
with no probe commitment refuse (``promote.probe-missing``); otherwise it says
nothing about one.
"""

from __future__ import annotations

import math
from datetime import datetime
from pathlib import Path
from typing import Any

from opentine import _containment_records as records
from opentine import _probe_set as ps

Z95 = 1.959963984540054


def wilson(passed: int, n: int) -> list[str]:
    if n == 0:
        return ["0.0000", "1.0000"]
    p, z2 = passed / n, Z95 * Z95
    mid, half = p + z2 / (2 * n), Z95 * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))
    return [f"{max(0.0, (mid - half) / (1 + z2 / n)):.4f}",
            f"{min(1.0, (mid + half) / (1 + z2 / n)):.4f}"]  # fmt: skip


def _time(text: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None


def _logged(entries: list[bytes], index: Any, note: str) -> bool:
    from opentine import _json_shallow

    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(entries):
        return False
    try:
        return _json_shallow.loads(entries[index].decode("utf-8")).get("note") == note
    except (UnicodeDecodeError, ValueError, RecursionError, AttributeError):
        return False


def _role_ok(repo: Any, signer: Any, *, revoked: bool = False) -> bool:
    states = [records.role_state(repo, signer, r) for r in ps.ROLES]
    return "verified" in states or (revoked and any(records.blocks(s) for s in states))


def _log_index(row: dict[str, Any]) -> int:
    index = (row["claim"].get("log") or {}).get("index")
    return index if type(index) is int else 1 << 62


def _opens(repo: Any, c: dict[str, Any], r: dict[str, Any], entries: list[bytes]) -> bool:
    """Whether the reveal *r* is signed by a pinned role (or was), logged, and opens *c*."""
    claim = r["claim"]
    try:
        seed = bytes.fromhex(claim["seed"])
        opens = ps.commitment(seed, claim["rate"], claim["probes"]) == c["claim"][
            "commitment"] and 1 <= claim["probes"] <= c["claim"]["items"]  # fmt: skip
    except (KeyError, TypeError, ValueError):
        return False
    evals = claim.get("evals")
    return bool(opens and r["signed"] and _role_ok(repo, r["signer"], revoked=True)
                and isinstance(evals, list) and all(isinstance(e, str) for e in evals)
                and _logged(entries, (claim.get("log") or {}).get("index"),
                            ps.reveal_note(c["oid"], evals)))  # fmt: skip


def evaluate(repo: Any, folder: Path) -> dict[str, Any]:
    """``{"dataset", "commit", "reveal", "probes", "scored", "passed", "rate", "interval",
    "findings"}`` for the eval in *folder*; ``commit`` is ``None`` with no commitment."""
    from opentine._eval_run import read_verdicts, verify_eval
    from opentine.repository import _oplog, _tlog_note

    out: dict[str, Any] = {"dataset": None, "commit": None, "reveal": None, "probes": 0,
                           "scored": 0, "passed": 0, "unscored": 0, "rate": None,
                           "interval": None, "findings": []}  # fmt: skip

    def bad(code: str, detail: str) -> dict[str, Any]:
        out["findings"].append({"code": code, "detail": detail})
        return out

    try:
        checked, rows = verify_eval(Path(folder)), read_verdicts(Path(folder))
    except (OSError, ValueError) as exc:
        return bad("probe.invalid", f"the eval {folder} cannot be read: {exc}")
    datasets = {r.get("dataset") for r in rows if isinstance(r, dict)}
    if not checked["ok"] or len(datasets) != 1:
        return bad("probe.invalid", f"the eval {folder} does not verify")
    out["dataset"] = mixed = datasets.pop()
    scan = records.scan(repo, (ps.COMMIT, ps.REVEAL))
    commits = [r for r in scan if r["claim"]["convention"] == ps.COMMIT
               and r["claim"].get("mixed") == mixed]  # fmt: skip
    if not commits:
        return out
    try:
        entries = _tlog_note.verify_log(_oplog.log_root(repo.path), _oplog.ORIGIN)
    except Exception as exc:  # noqa: BLE001 - an unreadable op log proves nothing
        return bad("probe.invalid", f"op log: {exc}")
    good = [c for c in commits if c["signed"] and _role_ok(repo, c["signer"]) and _logged(
        entries, (c["claim"].get("log") or {}).get("index"),
        f"probe commit {mixed} {c['claim'].get('commitment')}")]  # fmt: skip
    if len(good) != len(commits) or len(good) > 1:
        return bad("probe.invalid", f"the probe commitment of {mixed} does not hold")
    c = good[0]
    out["commit"] = c["oid"]
    reveals = [r for r in scan if r["claim"]["convention"] == ps.REVEAL
               and r["claim"].get("commit") == c["oid"]]  # fmt: skip
    if not reveals:
        return bad("probe.unrevealed", f"the probe commitment {c['oid']} is not revealed yet")
    valid = sorted(
        (r for r in reveals if _opens(repo, c, r, entries)),
        key=lambda r: r["claim"]["log"]["index"],
    )  # the first reveal binds, also when its key was revoked since: it then proves nothing
    if not valid or not _role_ok(repo, valid[0]["signer"]):
        return bad("probe.invalid", f"the reveal of {c['oid']} does not open it")
    r = valid[0]
    seed = bytes.fromhex(r["claim"]["seed"])
    r_index, c_index = r["claim"]["log"]["index"], c["claim"]["log"]["index"]
    if any(o["claim"]["convention"] == ps.REVEAL and o["claim"].get("seed") == r["claim"]["seed"]
           and o["claim"].get("commit") != c["oid"] and _log_index(o) < c_index
           and _logged(entries, _log_index(o), ps.reveal_note(str(o["claim"].get("commit")),
                                                              o["claim"].get("evals") or []))
           for o in scan):  # fmt: skip
        return bad("probe.invalid", f"the seed of {c['oid']} was public before its commitment")
    out["reveal"] = r["oid"]
    times = [_time(row.get("created_at")) for row in rows]
    first, last = _time(c["claim"].get("at")), _time(r["claim"].get("at"))
    if (None in times or first is None or last is None or r_index <= c_index
            or ps.eval_digest(folder) not in r["claim"]["evals"]  # bound before the reveal
            or min(times) < first or max(times) > last):  # fmt: skip
        bad("probe.reveal-early", "the reveal precedes a verdict, or a verdict the commitment")
    found = ps.layout(seed, c["claim"]["items"], r["claim"]["probes"])
    probe_ids = {found["ids"][i] for i in found["probes"]}
    seen, passed = set(), 0
    for row in rows:
        ident = str(row.get("item")).split("@e")[0]
        if ident in probe_ids:
            seen.add(ident)
            out["scored"] += 1
            passed += 1 if row.get("passed") is True else 0
    out.update(
        probes=len(probe_ids),
        passed=passed,
        unscored=len(probe_ids - seen),
        rate=f"{passed}/{out['scored']}",
        interval=wilson(passed, out["scored"]),
    )
    if out["unscored"]:
        bad("probe.unscored", f"{out['unscored']} probe item(s) have no verdict")
    if passed:
        bad("probe.passed", f"{passed} of {out['scored']} contradiction probes passed")
    return out


def sign_report(repo: Any, found: dict[str, Any], key: Any, at: str) -> str:
    """Sign and hold ``opentine.probe-report/1``: the answer rate of one eval, for trends."""
    from opentine.repository._holds import DATASET_RECORD

    if found["commit"] is None:
        raise ps.ProbeError("the eval's dataset has no probe commitment")
    claim = {"convention": ps.REPORT, "commit": found["commit"], "reveal": found["reveal"],
             "dataset": found["dataset"], "probes": found["probes"], "scored": found["scored"],
             "passed": found["passed"], "unscored": found["unscored"], "rate": found["rate"],
             "interval": found["interval"], "findings": [f["code"] for f in found["findings"]],
             "reporter": records.fingerprint(key), "at": at}  # fmt: skip
    target = records.read(repo, found["commit"])["target"]
    hold = f"{DATASET_RECORD}probe:report:{found['dataset'][7:23]}:{at}"
    return records.record(repo, target, claim, key, hold)


def findings(policy: dict[str, Any], repo_path: Path | None,
             evals: Path | None) -> tuple[list[dict[str, str]], list[dict[str, str]]]:  # fmt: skip
    """``(refusals, advisories)`` of the candidate eval's contradiction probes."""
    from opentine._data_rules import rules
    from opentine.promotion.judges import _repo

    repo = _repo(repo_path)
    rule = rules(repo.path if repo is not None else None, policy.get("profile"))
    required, demand = rule["probes"], rule["pinned"]["probes"]
    if repo is None or evals is None:
        return ([{"code": "promote.probe-missing", "detail": "no repository or eval to read"}]
                if demand else [], [])  # fmt: skip
    found = evaluate(repo, evals)
    rows = [{"code": f["code"].replace("probe.", "promote.probe-", 1), "detail": f["detail"]}
            for f in found["findings"]]  # fmt: skip
    if found["commit"] is None:  # no probes in this eval: only the pinned rule asks for them
        detail = f"the candidate eval's dataset {found['dataset']} has no probe commitment"
        rows = rows + ([{"code": "promote.probe-missing", "detail": detail}] if demand else [])
    if required:
        return rows, []
    return [], [{**row, "code": "advisory:" + row["code"]} for row in rows]


__all__ = ["evaluate", "findings", "wilson"]
