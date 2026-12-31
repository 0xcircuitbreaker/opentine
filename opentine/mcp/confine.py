"""Paths an MCP client names stay inside the opened repository.

``tine cost RUN`` and ``tine eval verify DIR`` take any path, because an
operator types it. The same argument from an MCP client was chosen by a model
that reads untrusted run content, so a run or folder it names must resolve,
symlinks followed, inside the repository's work tree or the runs directory.
Anything else is refused whether or not it exists, and a path that is outside
as written is refused before the file system is asked about it: on Windows a
look at ``\\\\host\\share`` alone signs in to that host.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from opentine._usage_error import UsageError
from opentine.mcp.errors import Refused

REASON = "outside-repository"
#: Entries of one eval folder that are checked for symlinks out of the repository.
MAX_ENTRIES = 10_000
MAX_MCP_RUN_BYTES = 256 * 1024 * 1024
#: What SQLite may open beside a database.
_SIDECARS = ("", "-wal", "-shm", "-journal")


def _refused() -> Refused:
    return Refused("only paths inside the opened repository can be read over MCP", REASON)


def root_of(repo_path: str | Path) -> Path:
    root = Path(repo_path).resolve()
    return root.parent if root.name == ".tine" else root


def _remote(value: str) -> bool:
    """A network share or a device path, in any mix of slashes."""
    return value[:2].replace("\\", "/") == "//"


def written_inside(value: str, roots: tuple[Any, ...], cwd: Any, path: Any = os.path) -> bool:
    """Whether *value*, read as text only, names something under one of *roots*."""
    if _remote(value):
        return False
    full = path.normcase(path.normpath(path.join(str(cwd), value)))
    for root in roots:
        base = path.normcase(path.normpath(str(root)))
        if full == base or full.startswith(base.rstrip(path.sep) + path.sep):
            return True
    return False


def _inside(path: Path, roots: tuple[Path, ...]) -> Path:
    try:
        found = path.resolve()
    except (OSError, RuntimeError):  # a symlink loop
        found = None
    if found is None or not any(found.is_relative_to(root) for root in roots):
        raise _refused()
    return found


def run_argument(value: str, repo_path: str | Path, runs_dir: str | Path) -> str:
    """*value* unchanged when it is a name (a run id or oid) or a ``.tine`` file inside."""
    path, roots = Path(value), (root_of(repo_path), Path(runs_dir).resolve())
    if not written_inside(value, roots, Path.cwd()) and (
        _remote(value) or path.anchor or ".." in path.parts
    ):
        raise _refused()
    try:
        exists = path.exists()
    except OSError as exc:  # a name the file system cannot hold
        raise UsageError("not a run id or .tine file") from exc
    if not exists and not path.anchor and ".." not in path.parts:
        return value
    found = _inside(path, roots)
    if exists and not (found.is_file() and found.suffix == ".tine"):
        raise UsageError("a run is named by its id or .tine file")
    return value


def folder_argument(value: str, repo_path: str | Path) -> str:
    """The folder *value* names (relative to the repository), with nothing linking out of it."""
    root = root_of(repo_path)
    if not written_inside(value, (root,), root):
        raise _refused()
    found = _inside(root / value, (root,))
    if found.is_dir():
        for count, entry in enumerate(found.iterdir()):
            if count >= MAX_ENTRIES:
                raise Refused(f"the folder holds over {MAX_ENTRIES} entries", "too-large")
            if entry.is_symlink():
                _inside(entry, (root,))
    return value if Path.cwd().resolve() == root else str(found)


def confined_run(root: Path, candidate: Path) -> Path | None:
    """*candidate* resolved, if it is a ``.tine`` file inside *root* within the size cap."""
    if not written_inside(str(candidate), (root,), root):
        return None
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        if not resolved.is_file() or resolved.suffix != ".tine":
            return None
        if resolved.stat().st_size > MAX_MCP_RUN_BYTES:
            raise ValueError("run artifact exceeds the MCP size limit")
        return resolved
    except (OSError, ValueError):
        return None


def own_database(store: str | Path, locate: Callable[[], Path]) -> Path:
    """The index *locate* finds, when neither it nor a file SQLite opens beside it is a link.

    ``query`` runs a model's SQL on this file, and a repository can ship a link
    to somebody's browser history under its name.
    """
    from opentine.kernel import KernelError
    from opentine.repository._paths import internal_path

    try:
        index = locate()  # refuses a link itself
        parts = index.relative_to(store).parts
        for suffix in _SIDECARS:
            internal_path(Path(store), *parts[:-1], parts[-1] + suffix)
    except KernelError as exc:
        raise Refused(f"the index is not a file of this repository: {exc}", REASON) from exc
    return index


def own_runs_dir(root: Path, runs_dir: str | Path) -> None:
    """Refuse a runs directory that is a link out of *root*."""
    try:
        _inside(Path(runs_dir), (root,))
    except Refused as exc:
        raise Refused(f"{runs_dir} links out of the repository", REASON) from exc


__all__ = ["confined_run", "folder_argument", "own_database", "own_runs_dir", "root_of",
           "run_argument", "written_inside"]  # fmt: skip
