"""Signed checkpoints of an optimizer's saved state, and ``resume-check`` (0.98, experimental).

``tine lineage checkpoint --from NAME RUN_DIR --run RUN --key-file KEY`` hashes every
file the adapter's ``state_globs`` match (the optimizer state file, the
candidate pool, the score log) and signs them as an **attestation** on RUN (an
existing object kind) whose claim follows ``opentine.lineage.checkpoint``
(docs/OPTIMIZER-ADAPTERS.md)::

    {"convention": "opentine.lineage.checkpoint", "adapter": NAME, "pinned": TEXT,
     "source_run_id": TEXT, "run": "run:sha256:HEX", "seq": N,
     "previous": null | "attestation:sha256:HEX", "label": null | TEXT,
     "files": [{"path", "sha256", "size"}]}

Checkpoints of one run form a chain (``seq`` 1 names no ``previous``; each
next one names the head before it and is signed by the same key). Each is held
under ``lineage-checkpoint:RUN``, a prefix ``tine repo hold release`` refuses, so a
loop cannot delete one. ``resume-check`` compares the run directory with the
chain head and lists every difference; with no checkpoint it fails closed.
Its ``resume.*`` codes are command-level, not ``tine verify`` codes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine._optimizer_adapters import Adapter, checked, resolve, state_files

CONVENTION = "opentine.lineage.checkpoint"
HOLD = "lineage-checkpoint:"  # never released (repository._holds)
_KEYS = ("convention", "adapter", "pinned", "source_run_id", "run", "seq", "previous",
         "label", "files")  # fmt: skip


class CheckpointError(ValueError):
    """A checkpoint that may not be taken (the message starts with its code)."""


def open_repo(path: Path) -> Any:
    from opentine.repo import Repo

    return Repo.open(Path(path))


def run_exists(repo: Any, run: str) -> None:
    from opentine._lineage import RUN_RE

    if not RUN_RE.fullmatch(run):
        raise ValueError("--run must be a run:sha256: oid")
    try:
        repo.get(run)
    except Exception as exc:  # noqa: BLE001 - any failure: the run is not here
        raise ValueError(f"run {run} is not in this repository") from exc


def refuse_optimizer(repo: Any, who: str, what: str) -> None:
    """A key the trust bundle (pinned or not) names as optimizer may not sign *what*."""
    from opentine._key_roles_pin import resolve as roles

    held = roles(Path(repo.path)).get("roles") or {}
    if who in set(held.get("optimizer", [])):
        raise CheckpointError(f"lineage.optimizer-signer: {who} is an optimizer key; it may "
                              f"not sign {what}")  # fmt: skip


def records(repo: Any, convention: str, run: str) -> list[dict[str, Any]]:
    """Every signed record of *convention* on *run* (unsigned ones are never trusted)."""
    from opentine._containment_records import scan

    return [r for r in scan(repo, (convention,)) if r["signed"] and r["target"] == run
            and isinstance(r["claim"], dict) and set(r["claim"]) >= {"run"}
            and r["claim"]["run"] == run]  # fmt: skip


def _finding(code: str, detail: str) -> dict[str, str]:
    return {"code": f"resume.{code}", "detail": detail}


def _well_typed(claim: dict[str, Any]) -> bool:
    files = claim["files"]
    return (type(claim["seq"]) is int and claim["seq"] >= 1
            and (claim["previous"] is None or isinstance(claim["previous"], str))
            and isinstance(files, list) and all(
                isinstance(f, dict) and isinstance(f.get("path"), str)
                and isinstance(f.get("sha256"), str) for f in files))  # fmt: skip


def chain(rows: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, list[dict[str, str]]]:
    """``(head, findings)`` of a run's checkpoint records: one root, no fork, one signer."""
    rows = [r for r in rows if set(r["claim"]) == set(_KEYS)]
    if not rows:
        return None, [_finding("no-checkpoint", "no signed checkpoint names this run")]
    bad = sorted(r["oid"] for r in rows if not _well_typed(r["claim"]))
    if bad:  # fails closed: a malformed signed record is never skipped
        return None, [_finding("chain-broken", f"{bad[0]} is not a well-formed checkpoint")]
    by_oid = {r["oid"]: r for r in rows}
    named = {r["claim"]["previous"] for r in rows}
    heads = sorted(r["oid"] for r in rows if r["oid"] not in named)
    roots = sorted(r["oid"] for r in rows if r["claim"]["previous"] is None)
    found = []
    if len(heads) != 1 or len(roots) != 1:
        found.append(_finding("checkpoint-fork", f"{len(roots)} roots and {len(heads)} heads: "
                              "the chain was forked"))  # fmt: skip
        return None, found
    head = by_oid[heads[0]]
    node, steps = head, 0
    while node is not None and steps <= len(rows):
        prev = node["claim"]["previous"]
        up = by_oid.get(prev) if prev is not None else None
        if prev is not None and up is None:
            found.append(_finding("chain-broken", f"{node['oid']} names a missing {prev}"))
        elif up is not None and (up["signer"] != node["signer"]
                                 or up["claim"]["seq"] + 1 != node["claim"]["seq"]):  # fmt: skip
            found.append(_finding("chain-broken", f"{node['oid']} changes signer or skips a "
                                  "sequence number"))  # fmt: skip
        elif up is None and node["claim"]["seq"] != 1:
            found.append(_finding("chain-broken", f"the root {node['oid']} is not seq 1"))
        node, steps = up, steps + 1
    return head, found


def compare(claim: dict[str, Any], adapter: Adapter, source: str | None,
            files: list[dict[str, Any]]) -> list[dict[str, str]]:  # fmt: skip
    """Every difference between a checkpoint *claim* and the run directory now."""
    out = []
    if claim["adapter"] != adapter.name:
        out.append(_finding("adapter-mismatch", f"checkpoint by {claim['adapter']}, not "
                            f"{adapter.name}"))  # fmt: skip
    if source is not None and claim["source_run_id"] != source:
        out.append(_finding("wrong-run", f"the directory is {source}; the checkpoint is "
                            f"{claim['source_run_id']}"))  # fmt: skip
    then = {f["path"]: f for f in claim["files"] if isinstance(f, dict) and "path" in f}
    now = {f["path"]: f for f in files}
    for path in sorted(set(then) | set(now)):
        if path not in now:
            out.append(_finding("file-missing", f"{path} was checkpointed and is gone"))
        elif path not in then:
            out.append(_finding("file-added", f"{path} is not in the checkpoint"))
        elif then[path].get("sha256") != now[path]["sha256"]:
            out.append(_finding("file-altered", f"{path} differs from the checkpoint"))
    return out


def _read(adapter: Adapter, run_dir: Path) -> tuple[str, list[dict[str, Any]]]:
    files = state_files(adapter, Path(run_dir))
    return checked(adapter.read(Path(run_dir)), adapter.name)["source_run_id"], files


def take(repo_path: Path, key: Any, *, adapter_name: str, run_dir: Path, run: str,
         label: str | None = None, at: str | None = None) -> dict[str, Any]:  # fmt: skip
    """Sign, file and hold the next checkpoint of *run*."""
    from opentine._containment_records import fingerprint, record

    repo = open_repo(repo_path)
    run_exists(repo, run)
    adapter = resolve(adapter_name)
    source, files = _read(adapter, run_dir)
    who = fingerprint(key)
    refuse_optimizer(repo, who, "a checkpoint")
    rows = records(repo, CONVENTION, run)
    head, problems = chain(rows) if rows else (None, [])
    if problems:
        raise CheckpointError(f"{problems[0]['code']}: {problems[0]['detail']}")
    if head is not None:
        if head["signer"] != who:
            raise CheckpointError(
                f"resume.chain-broken: the chain is signed by "
                f"{head['signer']}; sign the next checkpoint with that key"
            )
        if head["claim"]["source_run_id"] != source or head["claim"]["adapter"] != adapter.name:
            raise CheckpointError(
                f"resume.wrong-run: {run} checkpoints "
                f"{head['claim']['source_run_id']}, not {source}"
            )
    if label is not None and not (isinstance(label, str) and 0 < len(label) <= 128):
        raise ValueError("--label is 1 to 128 characters")
    claim = {"convention": CONVENTION, "adapter": adapter.name, "pinned": adapter.pinned,
             "source_run_id": source, "run": run,
             "seq": 1 if head is None else head["claim"]["seq"] + 1,
             "previous": None if head is None else head["oid"], "label": label,
             "files": files}  # fmt: skip
    oid = record(repo, run, claim, key, HOLD + run)
    return {"ok": True, "checkpoint": oid, "seq": claim["seq"], "previous": claim["previous"],
            "source_run_id": source, "files": len(files), "signer": who}  # fmt: skip


def resume_check(repo_path: Path, *, adapter_name: str, run_dir: Path, run: str,
                 expect: str | None = None,
                 signer: str | None = None) -> dict[str, Any]:  # fmt: skip
    """``{"ok", "checkpoint", "seq", "signer", "findings"}``: may the framework resume?"""
    repo = open_repo(repo_path)
    run_exists(repo, run)
    adapter = resolve(adapter_name)
    files = state_files(adapter, Path(run_dir), empty=True)  # a deleted file is a finding
    head, found = chain(records(repo, CONVENTION, run))
    try:
        source = checked(adapter.read(Path(run_dir)), adapter.name)["source_run_id"]
    except ValueError as exc:  # the hashes still answer; the reason is reported too
        source = None
        found.append(_finding("unreadable", f"{adapter.name} cannot read the directory: {exc}"))
    if head is not None:
        if expect is not None and head["oid"] != expect:
            found.append(_finding("not-head", f"{expect} is not the newest checkpoint "
                                  f"({head['oid']})"))  # fmt: skip
        if signer is not None and head["signer"] != signer:
            found.append(_finding("signer-mismatch", f"signed by {head['signer']}, not {signer}"))
        try:
            refuse_optimizer(repo, head["signer"], "a checkpoint")
        except CheckpointError as exc:
            found.append(_finding("optimizer-signer", str(exc).split(": ", 1)[1]))
        found += compare(head["claim"], adapter, source, files)
    return {"ok": not found, "checkpoint": head["oid"] if head else None,
            "seq": head["claim"]["seq"] if head else None,
            "signer": head["signer"] if head else None, "source_run_id": source,
            "files": len(files), "findings": found}  # fmt: skip


__all__ = ["CONVENTION", "HOLD", "CheckpointError", "chain", "compare", "records",
           "resume_check", "take"]  # fmt: skip
