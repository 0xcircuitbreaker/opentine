"""The folder a clone writes: a clone that fails leaves nothing it made behind."""

from __future__ import annotations

import os
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def discard_on_failure(path: str | Path) -> Iterator[None]:
    """Remove the repository, and then the empty folders, the block created when it raises."""
    root = Path(path).expanduser().resolve()
    tine = root if root.name == ".tine" else root / ".tine"
    new_root, new_tine = not os.path.lexists(root), not os.path.lexists(tine)
    made = [root] if new_root and root != tine else []
    made += [parent for parent in root.parents if new_root and not os.path.lexists(parent)]
    try:
        yield
    except BaseException:
        if new_tine:
            shutil.rmtree(tine, ignore_errors=True)
        try:
            for folder in made:
                folder.rmdir()
        except OSError:  # something else is in it now: not ours to remove
            pass
        raise


__all__ = ["discard_on_failure"]
