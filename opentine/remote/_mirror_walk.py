"""The text files of a mirrored commit, found within fixed limits (:mod:`._mirror_search`).

The upstream is anyone's repository: it may nest folders a thousand deep, name one file
from thousands of places, or hold folders that refer to each other so often that the whole
tree never ends. The walk therefore keeps its own stack instead of recursing, and stops at
a number of folders, files and bytes and after :data:`MAX_SECONDS`.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

from opentine import _mirror_git as gitio

MAX_DEPTH = 100
MAX_FOLDERS = 5000
MAX_SECONDS = 60.0
MAX_LOOKED_AT = 20_000  # files, binary ones too
_BATCH = 16  # blobs read at a time


class Walk:
    def __init__(self, repo: Path, commit: str, *, max_files: int, max_file: int, max_text: int,
                 clock=time.monotonic):  # fmt: skip
        self.repo, self.commit = repo, commit
        self.max_files, self.max_file, self.room = max_files, max_file, max_text
        self.clock = clock
        self._end = clock() + MAX_SECONDS
        self.late = False  # whether time ran out before the limits did

    def _timeout(self) -> bool:
        self.late = self.late or self.clock() >= self._end
        return self.late

    def files(self) -> Iterator[tuple[str, str, str | None]]:
        """``(blob id, path, text)`` of each text file, the text only where the id is new.

        A folder's own files come before its folders. A binary file counts towards
        :data:`MAX_LOOKED_AT`, not towards the files and bytes of the index.
        """
        looked: dict[str, bool] = {}  # blob id -> whether it is text
        seen: set[str] = set()
        folders = taken = 0
        stack = [(f"{self.commit}^{{tree}}", "", 0)]
        while stack and folders < MAX_FOLDERS and len(seen) < MAX_LOOKED_AT:
            if self._timeout():
                return
            tree, prefix, depth = stack.pop()
            folders += 1
            below, here = [], []
            for kind, oid, size, name in _entries(self.repo, tree):
                path = prefix + name
                if len(path) > gitio.MAX_PATH:
                    continue
                if kind == "tree" and depth < MAX_DEPTH:
                    below.append((oid, path + "/", depth + 1))
                elif kind == "blob" and size <= self.max_file and path not in seen:
                    if len(seen) >= MAX_LOOKED_AT:
                        break
                    seen.add(path)
                    here.append((oid, path))
            for at in range(0, len(here), _BATCH):
                if self._timeout():
                    return
                rows = here[at : at + _BATCH]
                texts = _texts(self.repo, [oid for oid, _ in rows if oid not in looked])
                for oid, path in rows:
                    text = texts.pop(oid, None)
                    if oid not in looked:
                        looked[oid] = text is not None and len(text) <= self.room
                        self.room -= len(text) if text and looked[oid] else 0
                    if looked[oid]:
                        self.room -= 4 * len(path)  # the index holds a path that many times
                        if taken >= self.max_files or self.room <= 0:
                            return
                        taken += 1
                        yield oid, path, None if text is None else text.decode("utf-8", "replace")
            stack += reversed(below)


def _texts(repo: Path, oids: list[str]) -> dict[str, bytes]:
    """The bytes of each of *oids* that is a text file."""
    found: dict[str, bytes] = {}
    if not oids:
        return found
    wanted = "".join(f"{oid}\n" for oid in dict.fromkeys(oids)).encode()
    out, at = gitio.git(repo, "cat-file", "--batch", data=wanted), 0
    while at < len(out):
        end = out.index(b"\n", at)
        oid, _kind, size = out[at:end].decode().split(" ")
        at = end + 1 + int(size) + 1
        data = out[end + 1 : at - 1]
        if b"\0" not in data[:8000]:
            found[oid] = data
    return found


def _entries(repo: Path, tree: str) -> list[tuple[str, str, int, str]]:
    """``(type, object id, size, name)`` of each entry of *tree*."""
    out = []
    for row in gitio.git(repo, "ls-tree", "-z", "-l", tree).split(b"\0"):
        if row:
            meta, _, name = row.partition(b"\t")
            _mode, kind, oid, size = meta.decode().split(None, 3)
            length = 0 if size.strip() == "-" else int(size)
            out.append((kind, oid, length, name.decode("utf-8", "replace")))
    return out


__all__ = ["MAX_DEPTH", "MAX_FOLDERS", "MAX_LOOKED_AT", "MAX_SECONDS", "Walk"]
