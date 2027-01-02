"""A JSON state file, parsed once per change instead of once per request.

The admin surface and the share links each keep one file for every tenant, and every
request needs them. :meth:`StateFile.read` keeps the parsed value until the file's time,
size or inode changes, so a large file costs a request one ``stat``. What it returns is
shared between requests: change the value of :meth:`StateFile.fresh` instead, under
:attr:`StateFile.lock`, and hand it to :meth:`StateFile.write`.
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any


class StateFile:
    def __init__(
        self,
        path: str | Path,
        shape: Callable[[Any], Any],
        save: Callable[[Path, str], object],
    ):
        """*shape* turns the parsed JSON (``None`` when there is no file) into the value
        :meth:`read` gives; *save* replaces the file with a text."""
        self.path = Path(path)
        self.lock = threading.RLock()
        self._shape, self._save = shape, save
        self._held: tuple[tuple[int, int, int], Any] | None = None

    def _mark(self) -> tuple[int, int, int] | None:
        try:
            found = os.stat(self.path)
        except OSError:
            return None
        return found.st_mtime_ns, found.st_size, found.st_ino

    def fresh(self) -> Any:
        """The stored JSON, parsed anew: the caller may change it."""
        try:
            return json.loads(self.path.read_bytes())
        except FileNotFoundError:
            return None

    def read(self) -> Any:
        mark, held = self._mark(), self._held
        if held is not None and held[0] == mark:
            return held[1]
        with self.lock:  # one parse at a time, never beside a write
            mark, held = self._mark(), self._held
            if held is not None and held[0] == mark:
                return held[1]
            value = self._shape(self.fresh())
            self._held = None if mark is None else (mark, value)
            return value

    def write(self, value: Any) -> None:
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._save(self.path, json.dumps(value, sort_keys=True))
            self._held = None


__all__ = ["StateFile"]
