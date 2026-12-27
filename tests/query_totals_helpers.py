"""Synthetic Claude Code transcripts and stores for the query total tests."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from opentine.graph import Run, RunStatus, StepKind
from opentine.query import index as qi
from opentine.query.rows import COLUMNS
from opentine.trace.schema import TraceEvent

#: 100 input + 1000 cache read + 200 cache write, 50 output, over 3 responses.
USAGE = {"input_tokens": 100, "output_tokens": 50, "cache_read_input_tokens": 1000,
         "cache_creation_input_tokens": 200}  # fmt: skip
IMPORT_TOKENS = {"tin": 3900, "tout": 150, "reads": 3000, "writes": 600}


def transcript(path: Path, session: str) -> Path:
    """Three responses, each written as two lines that repeat its usage, and their tool
    results; the first result line has no timestamp."""
    lines = [{"type": "user", "uuid": "u0", "timestamp": "2026-12-01T10:00:00Z",
              "message": {"role": "user", "content": f"fix {session}"}}]  # fmt: skip
    for i in range(3):
        call = f"toolu-{session}-{i}"
        for n, block in enumerate(
            (
                {"type": "text", "text": f"step {i}"},
                {"type": "tool_use", "id": call, "name": "Bash", "input": {"command": "ls"}},
            )
        ):
            lines.append({"type": "assistant", "uuid": f"a{i}-{n}", "requestId": f"q-{session}-{i}",
                          "timestamp": f"2026-12-01T10:0{i + 1}:00Z",
                          "message": {"id": f"msg-{session}-{i}", "role": "assistant",
                                      "model": "claude-sonnet-4-5", "content": [block],
                                      "usage": USAGE}})  # fmt: skip
        result = {"type": "tool_result", "tool_use_id": call, "content": "ok"}
        lines.append({"type": "user", "uuid": f"r{i}", "message": {"content": [result]},
                      **({"timestamp": f"2026-12-01T10:0{i + 1}:30Z"} if i else {})})  # fmt: skip
    path.write_text(
        "\n".join(json.dumps({**line, "sessionId": session}) for line in lines), "utf-8"
    )
    return path


def event(n: int, cost: float = 1.0) -> TraceEvent:
    return TraceEvent(kind="model", timestamp=1_800_000_000 + n, trace_id="t", span_id=f"s{n}",
                      parent_span_id=f"s{n - 1}" if n else None, model="m", cost=cost,
                      outputs={"n": n})  # fmt: skip


def stored_run(repo, name: str, costs=(1.0,), ref: bool = True, **fields) -> str:
    run = Run(id=name, model_info="m", created_at=1.0e9)
    run.status = fields.get("status", RunStatus.completed)
    for n, cost in enumerate(costs):
        run.add_step(StepKind.model, {"q": f"{name} {n}"}, {"a": n}, cost=cost)
    return repo.put_run(run, ref=f"heads/{name}" if ref else None).run_id


def forget(repo, ref: str) -> None:
    """Drop *ref* and its reflog, as expiry does later."""
    for folder in ("refs", "logs"):
        (repo.path / folder / ref).unlink(missing_ok=True)


def contents(repo) -> dict[str, list[tuple]]:
    """Every row of every table of the query index, in a fixed order."""
    with closing(sqlite3.connect(qi.index_path(repo.path))) as db:
        return {name: sorted(db.execute(f"SELECT * FROM {name}").fetchall(), key=repr)
                for name in (*COLUMNS, "indexed")}  # fmt: skip
