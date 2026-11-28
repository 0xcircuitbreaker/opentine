"""Scheduled clustering into issue records (0.94): ``tine issue sweep``.

A sweep clusters the repository's runs with the seeded ``transcripts cluster``
recipe (:mod:`opentine._transcript_cluster`) and records one issue
(:mod:`opentine._issue_record`, ``source = "sweep"``) per cluster of at least
``min_size`` runs that holds a run no earlier sweep saw. It is meant to be run
by a scheduler (cron, a CI job, an ingest hook): the state file
(``REPO/.tine/issues/sweep.json``) remembers when the last sweep ran and which
runs it saw, and a sweep before ``every`` seconds have passed does nothing.

The clock is injected: :func:`sweep` takes ``now`` (``tine issue sweep --now
TIME``, default the current time), so a schedule is tested by counting sweeps
at given instants, never by waiting. A ``now`` before the last sweep is refused
(the clock moved back). A state file that does not parse is refused, never
reset.

Naming a cluster is a plugin's job (``--labeller MODULE:ATTR``): a callable
given ``{"cluster", "size", "members", "exemplar"}`` that returns ``{"title",
"model", "digest"}``. Its answer and the plugin spec are the labelling
provenance of the record; nothing is labelled built in.
"""

from __future__ import annotations

import importlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from opentine import _json_shallow

STATE = Path(".tine") / "issues" / "sweep.json"
FORMAT = "opentine.issue-sweep-state/1"
_SPEC = re.compile(r"[A-Za-z_][\w.]*:[A-Za-z_]\w*")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def parse_time(text: str) -> datetime:
    if not isinstance(text, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", text):
        raise ValueError(f"a time is YYYY-MM-DDTHH:MM:SSZ, not {text!r}")
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def read_state(path: Path) -> dict[str, Any] | None:
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        return None
    doc = _json_shallow.loads(raw.decode("utf-8"))
    if not (isinstance(doc, dict) and doc.get("format") == FORMAT
            and isinstance(doc.get("last_at"), str) and isinstance(doc.get("seen"), list)
            and all(isinstance(s, str) for s in doc["seen"])):  # fmt: skip
        raise ValueError(f"{path} is not an {FORMAT} state file; refusing to reset it")
    parse_time(doc["last_at"])
    return doc


def _write_state(path: Path, doc: dict[str, Any]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes((json.dumps(doc, sort_keys=True, indent=1) + "\n").encode("utf-8"))
    os.replace(temporary, path)


def load_labeller(spec: str | None) -> Any:
    if spec is None:
        return None
    if not _SPEC.fullmatch(spec):
        raise ValueError(f"--labeller is MODULE:ATTR, not {spec!r}")
    module, _, attr = spec.partition(":")
    found = getattr(importlib.import_module(module), attr)
    if not callable(found):
        raise ValueError(f"{spec} is not callable")
    return found


def label(labeller: Any, spec: str | None, cluster: dict[str, Any],
          texts: dict[str, str]) -> tuple[str, dict[str, Any] | None]:  # fmt: skip
    """``(title, labeller provenance)`` for one cluster."""
    default = f"cluster {cluster['id']} ({cluster['size']} runs)"
    if labeller is None:
        return default, None
    answer = labeller({"cluster": cluster["id"], "size": cluster["size"],
                       "members": list(cluster["members"]),
                       "exemplar": texts.get(cluster["exemplar"], "")})  # fmt: skip
    if not (
        isinstance(answer, dict)
        and isinstance(answer.get("title"), str)
        and isinstance(answer.get("model"), str)
        and answer["model"]
        and (
            answer.get("digest") is None
            or (isinstance(answer["digest"], str) and _DIGEST.fullmatch(answer["digest"]))
        )
    ):
        raise ValueError(f"{spec} must return {{title, model, digest: sha256:HEX | null}}")
    return answer["title"][:200] or default, {
        "model": answer["model"],
        "digest": answer.get("digest"),
        "plugin": spec,
    }


def sweep(repo: Any, *, key: Any, now: str, every: int, min_size: int = 2,
          k: int | None = None, seed: int = 0, backend: str | None = None,
          labeller: str | None = None, state: Path | None = None) -> dict[str, Any]:  # fmt: skip
    """One scheduled sweep at the injected instant *now*."""
    from opentine import _issue_record as ir
    from opentine import _transcript_corpus as corpus
    from opentine._transcript_cluster import kmeans
    from opentine._transcript_space import Space, load_model

    if type(every) is not int or every < 1 or type(min_size) is not int or min_size < 1:
        raise ValueError("--every and --min-size are positive integers")
    path = Path(state) if state is not None else Path(repo.path).parent / STATE
    at, before = parse_time(now), read_state(path)
    if before is not None:
        last = parse_time(before["last_at"])
        if at < last:
            raise ValueError(f"the clock moved back: {now} is before the last sweep "
                             f"{before['last_at']}")  # fmt: skip
        if (at - last).total_seconds() < every:
            return {"due": False, "at": now, "last_at": before["last_at"], "runs": 0, "new": 0,
                    "clusters": 0, "recorded": [], "existing": 0}  # fmt: skip
    plugin = load_labeller(labeller)
    texts = corpus.from_repo(repo)
    space = Space(texts, model=load_model(backend))
    found = kmeans(space, k, seed)
    seen = set(before["seen"]) if before else set()
    new = set(space.ids) - seen
    backend_row = {n: v for n, v in space.backend().items() if n != "dim"}
    recorded, existing = [], 0
    for c in found["clusters"]:
        if c["size"] < min_size or not set(c["members"]) & new:
            continue
        recipe = {"corpus_digest": space.corpus_digest, "backend": backend_row, "k": k,
                  "seed": seed, "cluster": c["id"]}  # fmt: skip
        if ir.find(repo, ir.issue_id(c["members"], ir.recipe_digest(recipe))):
            existing += 1
            continue
        title, provenance = label(plugin, labeller, c, texts)
        recorded.append(ir.record(repo, title=title, evidence=c["members"], key=key, at=now,
                                  recipe=recipe, labeller=provenance, source="sweep"))  # fmt: skip
    _write_state(path, {"format": FORMAT, "last_at": now, "every": every,
                        "seen": sorted(seen | set(space.ids))})  # fmt: skip
    return {"due": True, "at": now, "last_at": before["last_at"] if before else None,
            "runs": len(space.ids), "new": len(new), "clusters": found["k"],
            "recorded": recorded, "existing": existing}  # fmt: skip


__all__ = ["FORMAT", "STATE", "label", "load_labeller", "parse_time", "read_state", "sweep"]
