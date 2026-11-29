"""The shared interface of optimizer and evolutionary-framework adapters (0.98, experimental).

An adapter turns one framework's run directory into a neutral shape, so ``tine
lineage import``, ``tine lineage checkpoint`` and ``tine lineage resume-check``
never depend on a framework's internals. Built-in adapters are :data:`BUILTIN`;
a third-party adapter is an ``opentine.optimizers`` entry point, loaded only
when the user pinned it with ``tine plugins allow optimizer NAME`` (it cannot
shadow a built-in name). An adapter object provides:

``pinned``       the framework release it was written against (text);
``state_globs``  the run-directory files a checkpoint covers (POSIX globs);
``read(run_dir)`` the neutral shape::

    {"source_run_id": TEXT, "framework_version": TEXT | None,
     "candidates": [{"id": TEXT, "slot": "prompt"|"code_tree"|"config",
                     "content": BYTES, "parents": [id, ...],
                     "scores": {NAME: "DECIMAL"}}],          # parents come first
     "rejected": {id: REASON}, "stage": None | {name, metric, comparator, threshold},
     "unrecorded_rejects": [ROW, ...]}  # proposals the framework kept no content for

Every adapter is experimental: upstream layouts change between releases, so an
adapter names the release it was written against and the layout it assumes
(docs/OPTIMIZER-ADAPTERS.md). Every file it reads goes through
:mod:`opentine._json_shallow` under a byte cap; nothing is ever unpickled.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from opentine import _json_shallow

MAX_FILE_BYTES = 64 * 1024 * 1024  # one state file an adapter parses
MAX_STATE_FILES = 10_000  # files one checkpoint covers
MAX_STATE_BYTES = 1 << 30  # bytes one checkpoint covers
MAX_CANDIDATES = 100_000
SLOTS = ("prompt", "code_tree", "config")
MAX_DIGITS = 34  # significant digits of one score
MAX_EXPONENT = 100  # |adjusted exponent| of one score: sums of them stay exact (_exact)


class AdapterError(ValueError):
    """A run directory an adapter cannot read, or an adapter that breaks the interface."""


@dataclass(frozen=True)
class Adapter:
    name: str
    pinned: str
    state_globs: tuple[str, ...]
    read: Callable[[Path], dict[str, Any]]
    builtin: bool = True


def _builtin() -> dict[str, Adapter]:
    from opentine import _optimizer_dspy, _optimizer_gepa

    return {a.name: a for a in (_optimizer_gepa.ADAPTER, _optimizer_dspy.ADAPTER)}


BUILTIN = ("gepa", "dspy")


def resolve(name: str) -> Adapter:
    """The built-in adapter *name*, else the allow-listed ``optimizer`` plugin."""
    found = _builtin().get(name)
    if found is not None:
        return found
    from opentine import plugins

    try:
        loaded = plugins.load("optimizer", name)
    except plugins.PluginError as exc:
        raise AdapterError(f"no adapter {name!r}: built-ins are {', '.join(BUILTIN)}; "
                           f"{exc}") from exc  # fmt: skip
    pinned, globs = getattr(loaded, "pinned", None), getattr(loaded, "state_globs", None)
    if not (isinstance(pinned, str) and pinned and isinstance(globs, (tuple, list)) and globs
            and all(isinstance(g, str) and g for g in globs)):  # fmt: skip
        raise AdapterError(f"optimizer plugin {name!r} names no pinned release or state_globs")
    return Adapter(name, pinned, tuple(globs), loaded.read, builtin=False)


def read_json(path: Path, *, max_bytes: int = MAX_FILE_BYTES) -> Any:
    """One JSON file under the byte cap, through :mod:`opentine._json_shallow`."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise AdapterError(f"{path.as_posix()} is not a regular file")
    if path.stat().st_size > max_bytes:
        raise AdapterError(f"{path.as_posix()} is over {max_bytes} bytes")
    try:
        return _json_shallow.loads(path.read_bytes(), object_pairs_hook=_json_shallow.unique_pairs)
    except (ValueError, RecursionError, UnicodeDecodeError) as exc:
        raise AdapterError(f"{path.as_posix()} is not JSON: {exc}") from exc


def decimal(value: Any, what: str) -> str:
    """A score as a finite decimal string (a bool or NaN is refused)."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise AdapterError(f"{what} is not a number")
    try:
        found = Decimal(repr(value) if isinstance(value, float) else str(value))
    except InvalidOperation as exc:
        raise AdapterError(f"{what} is not a number") from exc
    if not found.is_finite():
        raise AdapterError(f"{what} is not finite")
    if found and (len(found.as_tuple().digits) > MAX_DIGITS
                  or abs(found.adjusted()) > MAX_EXPONENT):  # fmt: skip
        raise AdapterError(f"{what} is out of range ({MAX_DIGITS} digits, exponent "
                           f"{MAX_EXPONENT})")  # fmt: skip
    return str(found)


def exact() -> Any:
    """A decimal context in which sums of :func:`decimal` scores are exact or raise."""
    from decimal import Context, Inexact, Overflow, Rounded

    return Context(prec=1000, Emax=10_000, Emin=-10_000, traps=[Inexact, Overflow, Rounded])


def state_files(adapter: Adapter, run_dir: Path, *, empty: bool = False) -> list[dict[str, Any]]:
    """``[{"path", "sha256", "size"}]`` for every regular file the adapter's globs match.

    A symlink, or a match that resolves outside *run_dir*, is refused: a checkpoint
    covers bytes inside the run directory only. None found is refused unless *empty*.
    """
    root = Path(run_dir)
    if not root.is_dir():
        raise AdapterError(f"{root.as_posix()} is not a directory")
    base = root.resolve()
    found: dict[str, Path] = {}
    for pattern in adapter.state_globs:
        for path in sorted(root.glob(pattern)):
            if path.is_symlink():
                raise AdapterError(f"{path.as_posix()} is a symlink: refused")
            if not path.is_file():
                continue
            if not path.resolve().is_relative_to(base):
                raise AdapterError(f"{path.as_posix()} resolves outside the run directory")
            found[path.relative_to(root).as_posix()] = path
            if len(found) > MAX_STATE_FILES:
                raise AdapterError(f"over {MAX_STATE_FILES} state files")
    total, out = 0, []
    for rel in sorted(found):
        raw = found[rel].read_bytes()
        total += len(raw)
        if total > MAX_STATE_BYTES:
            raise AdapterError(f"state files are over {MAX_STATE_BYTES} bytes")
        out.append({"path": rel, "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)})
    if not out and not empty:
        raise AdapterError(f"no {adapter.name} state file in {root.as_posix()} "
                           f"({', '.join(adapter.state_globs)})")  # fmt: skip
    return out


def _stage(stage: Any) -> None:
    keys = {"name", "metric", "comparator", "threshold"}
    if not (isinstance(stage, dict) and set(stage) == keys
            and all(isinstance(stage[k], str) for k in keys)):  # fmt: skip
        raise AdapterError("an adapter stage is {name, metric, comparator, threshold}")


def checked(shape: Any, name: str) -> dict[str, Any]:
    """*shape* as :func:`read` must return it; raises :class:`AdapterError`."""
    keys = {"source_run_id", "framework_version", "candidates", "rejected", "stage",
            "unrecorded_rejects"}  # fmt: skip
    if not (isinstance(shape, dict) and set(shape) == keys):
        raise AdapterError(f"adapter {name} returned another shape than the interface's")
    if not (isinstance(shape["source_run_id"], str) and 0 < len(shape["source_run_id"]) <= 256):
        raise AdapterError("source_run_id is 1 to 256 characters")
    if shape["framework_version"] is not None and not isinstance(shape["framework_version"], str):
        raise AdapterError("framework_version is null or text")
    rows = shape["candidates"]
    if not (isinstance(rows, list) and 0 < len(rows) <= MAX_CANDIDATES):
        raise AdapterError(f"a run has 1 to {MAX_CANDIDATES} candidates")
    seen: set[str] = set()
    for row in rows:
        if not (isinstance(row, dict) and set(row) == {"id", "slot", "content", "parents",
                                                       "scores"}):  # fmt: skip
            raise AdapterError("a candidate is {id, slot, content, parents, scores}")
        if not isinstance(row["id"], str) or row["id"] in seen:
            raise AdapterError(f"candidate id {row['id']!r} is not distinct text")
        if row["slot"] not in SLOTS or not isinstance(row["content"], bytes):
            raise AdapterError(f"candidate {row['id']} names no slot or bytes content")
        parents = row["parents"]
        if not (isinstance(parents, list) and all(p in seen for p in parents)
                and len(set(parents)) == len(parents)):  # fmt: skip
            raise AdapterError(f"candidate {row['id']} names a parent not listed before it")
        scores = row["scores"]
        if not (isinstance(scores, dict) and all(isinstance(k, str) for k in scores)):
            raise AdapterError(f"candidate {row['id']} scores are {{name: decimal}}")
        for key, value in scores.items():
            if decimal(value, f"candidate {row['id']} score {key}") != value:
                raise AdapterError(f"candidate {row['id']} score {key} is not a decimal string")
        seen.add(row["id"])
    rejected = shape["rejected"]
    if not (isinstance(rejected, dict) and set(rejected) <= seen
            and all(isinstance(v, str) and v for v in rejected.values())):  # fmt: skip
        raise AdapterError("rejected maps listed candidate ids to a reason")
    if shape["stage"] is not None:
        _stage(shape["stage"])
    elif rejected:
        raise AdapterError("a run with rejected candidates names the stage that rejected them")
    if not isinstance(shape["unrecorded_rejects"], list):
        raise AdapterError("unrecorded_rejects is a list")
    return shape


__all__ = ["BUILTIN", "MAX_FILE_BYTES", "SLOTS", "Adapter", "AdapterError", "checked",
           "decimal", "exact", "read_json", "resolve", "state_files"]  # fmt: skip
