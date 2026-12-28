"""List a repository's packs while another process may be replacing them.

A gc publishes the new pack, then removes the ones it replaces. One pass over
the directory can miss both: the new name if it appeared behind the pass, the old
one if it went before the pass reached it. Reading that as "no such object" fails
a healthy recording, so a listing counts only when nothing moved under it.
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path

INDEX_NAME = re.compile(r"^[0-9a-f]{64}\.tidx$")
_ATTEMPTS = 8
#: A change this recent may share its timestamp with the pass that missed it.
_SETTLED_NS = 50_000_000

Listing = tuple[tuple[str, int, int], ...]


def _once(directory: Path) -> Listing | None:
    """One pass; ``None`` when a listed index was gone before it could be inspected."""
    found = []
    with os.scandir(directory) as stream:
        for entry in stream:
            if INDEX_NAME.fullmatch(entry.name):
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    return None
                found.append((entry.name, info.st_size, info.st_mtime_ns))
    return tuple(sorted(found))


def scan_packs(directory: Path) -> Listing:
    """``(name, size, mtime)`` of every pack index, from a pass nothing interrupted."""
    listing: Listing | None = None
    last: Listing | None = None
    for _ in range(_ATTEMPTS):
        try:
            before = os.stat(directory).st_mtime_ns
            previous, listing = listing, _once(directory)
            after = os.stat(directory).st_mtime_ns
        except FileNotFoundError:
            return ()  # no packs directory: nothing was ever packed
        if listing is None:
            continue
        last = listing
        if listing == previous or (before == after and time.time_ns() - after > _SETTLED_NS):
            break
    if last is None:  # callers retry an OSError; "no packs" would be a wrong answer
        raise OSError("the packs directory kept changing while it was read")
    return last
