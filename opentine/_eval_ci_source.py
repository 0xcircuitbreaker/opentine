"""Where an eval config, its dataset and its scorer are read from (``tine eval ci``).

An eval's ``outputs`` are what is judged; its config, ``dataset``, JSON Schema and
``python:`` scorer do the judging. ``tine review runner`` reads those beside the
operator's config, and ``tine eval ci --config-from REV`` reads them from a commit
(:func:`at_commit`), so a change under review is judged by files it does not supply.
Without either, they are read in the checkout, and a ``python:`` scorer found there
runs only with ``--trust-tree``.

A ``python:`` scorer always runs in the isolated child (:mod:`._scorer_isolated`):
the process that signs never imports it, and a signing key kept in a directory the
scorer may read is refused.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from opentine import _safe_write
from opentine._eval_scorers import Scorer, ScorerError, parse

MAX_FILES = 2000


@dataclass(frozen=True)
class Source:
    """``data`` holds the dataset, schema and scorer files; ``python`` allows ``python:``."""

    data: Path
    python: bool = False
    private: tuple[Path, ...] = ()  # key files no scorer may be able to read

    def allow(self, spec: str) -> None:
        """Refuse a ``python:`` scorer this source may not run."""
        if spec.startswith("python:") and not self.python:
            raise ScorerError(
                f"scorer {spec} is code from the checkout, which is not run by default: use "
                "--trust-tree when the checkout is your own, or read the config from a "
                "reviewed commit (--config-from) or from outside the checkout"
            )

    def scorer(self, spec: str, **judge: Any) -> Scorer:
        kind, _, rest = spec.partition(":")
        if kind == "json-schema" and rest:
            return parse(f"{kind}:{(self.data / rest).as_posix()}")
        if kind != "python":
            return parse(spec, **judge)
        self.allow(spec)
        from opentine._scorer_isolated import import_paths, isolated

        location, _, func = rest.rpartition(":")
        if location.endswith(".py"):
            spec = f"python:{(self.data / location).as_posix()}:{func}"
        readable = [Path(p).resolve() for p in import_paths(spec)[0]]
        for key in self.private:
            if any(key.resolve().is_relative_to(folder) for folder in readable):
                raise ScorerError(f"the key {key} is in a directory the scorer may read; move it")
        return isolated(spec)


def _files(entry: dict[str, Any]) -> tuple[list[str], list[str]]:
    """The files and the scorer directories an ``[[eval]]`` names."""
    kind, _, rest = entry["scorer"].partition(":")
    files, folders = [entry["dataset"]], []
    if kind == "json-schema" and rest:
        files.append(rest)
    location = rest.rpartition(":")[0]
    if kind == "python" and location.endswith(".py"):
        folders.append(location.rpartition("/")[0])
    return files, folders


@contextmanager
def at_commit(repo: Path, revision: str, config: str) -> Iterator[tuple[Path, Path]]:
    """``(config, data)`` as they are in commit *revision* of the repository at *repo*."""
    from opentine import _eval_ci, _git_link

    try:
        commit = _git_link.resolve_commit(repo, revision)
        prefix = _git_link.git(repo, "rev-parse", "--show-prefix").strip()
    except _git_link.GitLinkError as exc:
        raise _eval_ci.ConfigError(f"--config-from {revision}: {exc}") from exc
    with tempfile.TemporaryDirectory(prefix="tine-eval-") as made:
        root = Path(made)

        def fetch(name: str, what: str) -> Path:
            _eval_ci._relative(name, what)
            target = root / name
            _safe_write.make_dir(target.parent)
            _safe_write.write_bytes(target, _git_link.git_raw(repo, "cat-file", "blob",
                                                 f"{commit}:{prefix}{name}"))  # fmt: skip
            return target

        try:
            where = fetch(config, "--config with --config-from")
            for entry in _eval_ci.load(where):
                files, folders = _files(entry)
                for folder in folders:
                    listed = _git_link.git(repo, "ls-tree", "-r", "-z", "--name-only", commit,
                                           "--", f"{folder}/" if folder else ".")  # fmt: skip
                    names = [n for n in listed.split("\0") if n]
                    if len(names) > MAX_FILES:
                        raise ScorerError("keep each python scorer in a directory of its own")
                    files += names
                for name in files:
                    fetch(name, f"eval {entry['name']}: {name}")
        except _git_link.GitLinkError as exc:
            raise _eval_ci.ConfigError(f"--config-from {revision}: {exc}") from exc
        yield where, root


def inside(path: Path, tree: Path) -> bool:
    """Whether *path*, as named or once its links are followed, is in *tree*."""
    named = Path(os.path.abspath(path))
    return any(p.is_relative_to(tree.resolve()) for p in (path.resolve(), named)) or (
        named.is_relative_to(os.path.abspath(tree))
    )


__all__ = ["Source", "at_commit", "inside"]
