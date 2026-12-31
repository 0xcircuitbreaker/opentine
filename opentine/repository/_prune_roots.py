"""What ``tine prune`` must keep: every root, and everything reachable from one.

Roots are found conservatively, by *scanning* rather than by parsing, so a
namespace or record a later release adds is still honoured:

* every file under ``refs/`` (heads, tags, notes, annotations, any namespace),
  ``logs/`` (every unexpired reflog row, old and new side), ``shallow`` (the
  shallow boundary), ``worktrees/``, and any other repository file outside the
  object store, packs and rebuildable indexes (a derived index names every run
  it was built from, so counting it as a root would keep those runs forever);
* every annotation and attestation object (nothing links *to* them);
* runs named by the enclosing git repository's ``Tine-Run`` trailers and
  ``refs/notes/tine`` notes, when the repository lives in a git checkout.

Reachability follows the kernel's links *and* any object id that appears in an
object's bytes, so a reference carried in a blob or an attribute is kept too.
A root source, or a stored object, that cannot be read makes the plan *unsafe*:
prune then deletes nothing. The query index and every total over runs start from
the same :func:`all_roots` and :func:`reachable` (:mod:`._live_runs`), so they
never list a run prune would call garbage.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable, Iterator
from functools import partial
from pathlib import Path

from opentine.kernel import KernelError, ObjectEnvelope, validate_links
from opentine.repository import _winretry
from opentine.repository._paths import internal_path
from opentine.repository._types import ObjectReader, Repo

OID_BYTES = re.compile(rb"(?:blob|event|run|attestation|annotation):sha256:[0-9a-f]{64}")
#: Repository files never treated as roots: the object store itself and caches.
_STORE = {"objects", "packs", "indexes", "config.json", "gc.lock", "prune-quarantine", "dicts",
          "query", "index", "transcripts"}  # fmt: skip
#: Derived indexes kept inside a folder that also holds records.
_DERIVED = (("integrity", "canary-index.sqlite"), ("lineage", "index"))
#: What only remembers where refs were: reflogs and the transparency and op logs.
HISTORY = frozenset({"logs", "log"})
MAX_ROOT_FILE = 16 * 1024 * 1024


class UnsafePlan(KernelError):
    """A root source could not be read; deleting anything would be a guess."""


def _scan_file(path: Path, found: set[str], limit: int | None = MAX_ROOT_FILE) -> None:
    try:
        size = path.lstat().st_size
        if limit is not None and size > limit:
            raise UnsafePlan(f"{path.name}: root file too large to scan ({size} bytes)")
        # Windows: a ref or lock mid-replace is briefly unreadable; a denial that
        # persists past the retries still makes the plan unsafe (fail closed).
        data = _winretry.read_bytes(path, (size if limit is None else limit) + 1)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise UnsafePlan(f"cannot read root file {path.name}: {exc}") from exc
    found.update(match.decode("ascii") for match in OID_BYTES.findall(data))


Listing = tuple[Path, Path, list[str]]  # relative directory, path, file names


def _walk(root: Path, history: bool | None = None) -> Iterator[Listing]:
    """``(relative directory, path, file names)`` of everything that may name a root.

    *history* ``True`` walks only :data:`HISTORY`, ``False`` everything else.
    """
    base = internal_path(root)
    for directory, names, files in os.walk(base, followlinks=False):
        relative = Path(directory).relative_to(base)
        if relative == Path("."):
            names[:] = [name for name in names if name not in _STORE]
            files = [name for name in files if name not in _STORE]
            if history is not None:
                names[:] = [name for name in names if (name in HISTORY) == history]
                files = [] if history else files
        for parent, derived in _DERIVED:
            if relative == Path(parent):
                names[:] = [name for name in names if name != derived]
                files = [name for name in files if not name.startswith(derived)]
        names.sort()
        yield relative, Path(directory), files


def file_roots(
    root: Path, *, history: bool | None = None, problems: list[str] | None = None
) -> set[str]:
    """Object ids named anywhere in the repository outside the object store.

    *history*: only what records past ref moves, or all but that. A file that cannot be read raises
    :class:`UnsafePlan`; a reader that deletes nothing passes *problems* to
    collect the message (and to scan a file of any size) instead.
    """
    found: set[str] = set()
    for _, directory, files in _walk(root, history):
        for name in files:
            path = directory / name
            if path.is_symlink() or not path.is_file():
                continue
            try:
                _scan_file(path, found, MAX_ROOT_FILE if problems is None else None)
            except UnsafePlan as exc:
                if problems is None:
                    raise
                problems.append(str(exc))
    return found


def roots_stat(root: Path) -> list[str]:
    """Stat lines that change when a root file is added, replaced or removed.

    Refs, reflogs and records are written by rename, which touches their
    folder, so folders stand in for the files in them; files at the top are
    listed themselves.
    """
    lines = []
    for relative, directory, files in _walk(root):
        if relative == Path("."):
            for name in sorted(files):
                info = os.lstat(directory / name)
                lines.append(f"{name} {info.st_size} {info.st_mtime_ns}")
        else:
            lines.append(f"{relative.as_posix()} {os.lstat(directory).st_mtime_ns}")
    return lines


def all_roots(
    repo: Repo, *, git_links: bool = True, history: bool | None = None,
    problems: list[str] | None = None,
) -> set[str]:  # fmt: skip
    """Everything prune keeps an object for: files, holds, associations, git links.

    *history* and *problems* as in :func:`file_roots`.
    """
    from opentine.repository._holds import held_oids, holds_path
    from opentine.repository._objects import iter_typed_object_oids

    roots = file_roots(repo.path, history=history, problems=problems)
    roots.update(iter_typed_object_oids(repo.path, {"annotation", "attestation"}, limit=10**8))
    sources: tuple[tuple[Callable[[], Iterable[str]], str], ...] = (
        # The holds were scanned above too; this read fails closed.
        (lambda: held_oids(holds_path(repo)), ""),
        (lambda: git_roots(repo.worktree) if git_links else (),
         "; pass --no-git-links to prune without them"),
    )  # fmt: skip
    for read, advice in sources:
        try:
            roots.update(read())
        except (KernelError, ValueError, OSError) as exc:
            if problems is None:
                if not advice:
                    raise
                raise UnsafePlan(f"{exc}{advice}") from exc
            problems.append(str(exc))
    return roots


def in_git_checkout(worktree: Path) -> bool:
    return (worktree / ".git").exists()


def git_roots(worktree: Path) -> set[str]:
    """Runs a surrounding git checkout names in trailers or ``refs/notes/tine``."""
    if not in_git_checkout(worktree):
        return set()
    from opentine import _git_scan
    from opentine._git_link import GitLinkError

    log = ("log", "--all", "--notes=refs/notes/tine", "--format=%B%n%N")
    try:
        found = _git_scan.git_matches(worktree, OID_BYTES, *log)
    except (GitLinkError, OSError) as exc:
        raise UnsafePlan(f"cannot read git trailers/notes in {worktree} ({exc})") from exc
    return {match.decode("ascii") for match in found}


def git_state(worktree: Path) -> str:
    """The commits :func:`git_roots` would read, cheaply; it changes when they may."""
    if not in_git_checkout(worktree):
        return ""
    from opentine._git_link import GitLinkError, git

    try:
        return git(worktree, "show-ref", "--head")
    except (GitLinkError, OSError):
        return "no refs"  # none yet, or git is missing: git_roots reports it


def read_links(repo: ObjectReader, oid: str) -> tuple[ObjectEnvelope, set[str]]:
    """One stored object and every object id it links or mentions.

    ``KeyError`` when it is not stored; :class:`UnsafePlan` when it is stored
    but cannot be read.
    """
    try:
        raw = repo.raw(oid)
    except KeyError:
        raise  # not stored here: a shallow boundary, or an id in prose
    except (ValueError, OSError) as exc:
        if not repo.has(oid):
            raise KeyError(oid) from exc  # vanished, or not an id this store can hold
        # Stored but unreadable (corrupt, or its codec is unavailable): its
        # links are unknown, so anything below it might be deleted wrongly.
        raise UnsafePlan(f"cannot read stored object {oid}: {exc}") from exc
    try:  # also checks the bytes against the id: a corrupt copy is caught
        envelope = ObjectEnvelope.decode(raw, oid)
    except (KernelError, ValueError) as exc:
        raise UnsafePlan(f"cannot read stored object {oid}: {exc}") from exc
    links = {match.decode("ascii") for match in OID_BYTES.findall(raw)}
    try:
        links.update(validate_links(envelope))
    except (KernelError, ValueError):
        pass
    return envelope, links


def _links(repo: ObjectReader, oid: str) -> set[str]:
    return read_links(repo, oid)[1]


def reachable(
    repo: ObjectReader, roots: Iterable[str], links: Callable[[str], Iterable[str]] | None = None
) -> set[str]:
    """Every stored object reachable from *roots*.

    Only a truly absent object is skipped; one that is stored but cannot be
    read raises :class:`UnsafePlan`. *links* (:mod:`._link_cache`) answers for an
    object already read, raising ``KeyError`` for one not stored; prune never
    passes it, so a delete is always decided from the objects themselves.
    """
    links = links or partial(_links, repo)
    seen: set[str] = set()
    stack = sorted(roots)
    while stack:
        oid = stack.pop()
        if oid in seen:
            continue
        try:
            found = links(oid)
        except KeyError:
            continue
        seen.add(oid)
        stack.extend(link for link in found if link not in seen)
    return seen
