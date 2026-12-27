"""Paths an MCP client names stay inside the opened repository.

``tine cost RUN`` and ``tine eval verify DIR`` take any path, because an
operator types it. The same argument from an MCP client was chosen by a model
that reads untrusted run content, so a run or folder it names must resolve,
symlinks followed, inside the repository's work tree or the runs directory.
Anything else is refused whether or not it exists.
"""

from __future__ import annotations

from pathlib import Path

from opentine._usage_error import UsageError
from opentine.mcp.errors import Refused

REASON = "outside-repository"
#: Entries of one eval folder that are checked for symlinks out of the repository.
MAX_ENTRIES = 10_000


def root_of(repo_path: str | Path) -> Path:
    root = Path(repo_path).resolve()
    return root.parent if root.name == ".tine" else root


def _inside(path: Path, roots: tuple[Path, ...]) -> Path:
    try:
        found = path.resolve()
    except (OSError, RuntimeError):  # a symlink loop
        found = None
    if found is None or not any(found.is_relative_to(root) for root in roots):
        raise Refused("only paths inside the opened repository can be read over MCP", REASON)
    return found


def run_argument(value: str, repo_path: str | Path, runs_dir: str | Path) -> str:
    """*value* unchanged when it is a run id, a ref, or a ``.tine`` file inside."""
    path = Path(value)
    try:
        exists = path.exists()
    except OSError as exc:  # a name the file system cannot hold
        raise UsageError("not a run id, ref or .tine file") from exc
    if not exists and not path.anchor and ".." not in path.parts:
        return value
    found = _inside(path, (root_of(repo_path), Path(runs_dir).resolve()))
    if exists and not (found.is_file() and found.suffix == ".tine"):
        raise UsageError("a run is named by its id, ref or .tine file")
    return value


def folder_argument(value: str, repo_path: str | Path) -> str:
    """The folder *value* names (relative to the repository), with nothing linking out of it."""
    root = root_of(repo_path)
    found = _inside(root / value, (root,))
    if found.is_dir():
        for count, entry in enumerate(found.iterdir()):
            if count >= MAX_ENTRIES:
                raise Refused(f"the folder holds over {MAX_ENTRIES} entries", "too-large")
            if entry.is_symlink():
                _inside(entry, (root,))
    return value if Path.cwd().resolve() == root else str(found)


__all__ = ["folder_argument", "root_of", "run_argument"]
