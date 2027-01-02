"""Whether reasoning traces were part of a training objective (0.93).

``tine dataset cot-claim RUN --value true|false|unknown --training-data FILE...``
signs ``opentine.cot-in-objective/1`` on the training run *RUN*: the value and
the digests of the datasets it trained on. Only a pinned ``auditor``, ``policy``
or ``curator`` key may sign one, never an ``optimizer`` key (the party whose
training is described).

:func:`findings` is the ``tine promote --training-data`` check. For each dataset
it reads every claim naming its digest (signed by a pinned role; others are
ignored) and finds (command-level codes). A claim by a key revoked since can only
contradict another one or the data:

``cot-claim-missing``       no claim names the dataset;
``cot-claim-contradicted``  claims disagree, or a claim says ``false`` while the
                            recorded data says otherwise: an item carries a
                            reasoning field (``reasoning``, ``thinking``, ``thoughts``,
                            ``chain_of_thought``, ``scratchpad``, ... ignoring case and
                            separators), or the dataset is self-generated
                            (:mod:`opentine._data_status`) and holds the text of a
                            ``think`` step of a producing run (case and whitespace ignored);
``cot-lineage-unreadable``  a producing run of a self-generated dataset cannot be
                            loaded, so a ``false`` cannot be checked;
``cot-claim-unknown``       the claim says ``unknown`` (advisory only).

The first three refuse under the rsi profile or the pinned ``data.cot_claim``
rule (:mod:`opentine._data_rules`) and are advisory otherwise (D12).
"""

from __future__ import annotations

from typing import Any

from opentine import _containment_records as records

CLAIM = "opentine.cot-in-objective/1"
ROLES = ("auditor", "policy", "curator")
VALUES = ("true", "false", "unknown")
REASONING_KEYS = frozenset({"reasoning", "reasoningcontent", "reasoningtrace", "thinking",
                            "thought", "thoughts", "chainofthought", "cot", "scratchpad",
                            "rationale"})  # fmt: skip
MIN_TRACE = 32
MAX_DEPTH = 32


def sign(repo: Any, run: str, value: str, datasets: list[str], key: Any, at: str) -> str:
    """Sign and hold the claim on the training run *run*; the attestation id."""
    from opentine.repository._holds import DATASET_RECORD

    if value not in VALUES:
        raise ValueError(f"the value is one of {', '.join(VALUES)}")
    if not datasets or any(not str(d).startswith("sha256:") for d in datasets):
        raise ValueError("a claim names the training datasets by digest")
    fp = records.fingerprint(key)
    if not any(records.role_state(repo, fp, r) == "verified" for r in ROLES):
        raise PermissionError("refusing: the claim is signed by a pinned auditor, policy or "
                              "curator key, never an optimizer key")  # fmt: skip
    claim = {"convention": CLAIM, "run": run, "value": value, "datasets": sorted(set(datasets)),
             "claimant": fp, "at": at}  # fmt: skip
    return records.record(repo, run, claim, key, f"{DATASET_RECORD}cot:{run[4:28]}:{at}")


def claims(repo: Any, digest: str) -> list[dict[str, Any]]:
    """Signed claims by a pinned role that name *digest*; ``live`` is false for a revoked key."""
    out = []
    for row in records.scan(repo, (CLAIM,)):
        c, states = row["claim"], [records.role_state(repo, row["signer"], r) for r in ROLES]
        if (row["signed"] and c.get("claimant") == row["signer"] and c.get("value") in VALUES
                and isinstance(c.get("datasets"), list) and digest in c["datasets"]
                and any(records.blocks(s) for s in states)):  # fmt: skip
            out.append({**row, "live": "verified" in states})
    return out


def _walk(value: Any, depth: int = 0):
    """``(key, value)`` pairs and strings of a JSON value, depth-limited."""
    if depth > MAX_DEPTH:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            yield k, v
            yield from _walk(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            yield from _walk(v, depth + 1)
    elif isinstance(value, str):
        yield None, value


def _key(k: Any) -> str:
    return "".join(c for c in str(k).casefold() if c.isalnum())


def _norm(text: str) -> str:
    return " ".join(text.casefold().split())


def has_reasoning(items: list[Any]) -> bool:
    """Any item field named like a reasoning trace (case, ``_``/``-`` ignored), non-empty."""
    return any(k is not None and _key(k) in REASONING_KEYS and v not in (None, "", [], {})
               for item in items for k, v in _walk(item))  # fmt: skip


def _traces(repo: Any, run: str) -> list[str]:
    """Texts of the ``think`` steps of *run* (``KeyError``/``OSError`` when unreadable)."""
    loaded = repo.load_run(run)
    out = []
    for step in loaded.steps:
        if str(step.kind) == "think":
            for part in (step.inputs, step.outputs):
                out += [s for k, s in _walk(part) if k is None and len(s) >= MIN_TRACE]
    return out


def judge(repo: Any, path: Any, found: dict[str, Any]) -> list[dict[str, str]]:
    """Unscoped findings (``cot-claim-*``) for training on the dataset at *path*."""
    from opentine._data_fingerprint import read_items

    name = found["digest"]
    rows = claims(repo, name)
    if not any(r["live"] for r in rows):
        return [{"code": "cot-claim-missing", "detail": f"no pinned claim says whether "
                 f"reasoning traces of {name} were in the training objective"}]  # fmt: skip
    values = {r["claim"]["value"] for r in rows}
    if len(values - {"unknown"}) > 1:
        return [{"code": "cot-claim-contradicted", "detail": f"claims on {name} disagree"}]
    unsure = [{"code": "cot-claim-unknown", "detail": f"the claim on {name} is unknown"}]
    rest = unsure if {r["claim"]["value"] for r in rows if r["live"]} == {"unknown"} else []
    if "false" not in values:
        return rest
    items = read_items(path)
    if has_reasoning(items):
        return [{"code": "cot-claim-contradicted", "detail": f"{name} is claimed free of "
                 "reasoning traces but its items carry a reasoning field"}]  # fmt: skip
    text = "\x00".join(_norm(s) for k, s in _walk(items) if k is None)
    for run in found["self_generated"]["runs"] if found["self_generated"]["marked"] else []:
        try:
            traces = _traces(repo, run)
        except (KeyError, OSError, ValueError) as exc:
            return [
                {
                    "code": "cot-lineage-unreadable",
                    "detail": f"producing run {run} of {name} cannot be read: {exc}",
                }
            ]
        if any(_norm(t) in text for t in traces):  # case and whitespace do not hide a trace
            return [
                {
                    "code": "cot-claim-contradicted",
                    "detail": f"{name} is claimed free of "
                    f"reasoning traces but holds a think step of its producing run {run}",
                }
            ]
    return rest


__all__ = ["CLAIM", "REASONING_KEYS", "ROLES", "VALUES", "claims", "has_reasoning", "judge",
           "sign"]  # fmt: skip
