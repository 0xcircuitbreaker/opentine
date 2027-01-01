"""The folder a clone writes: a clone that fails leaves nothing it made behind."""

from __future__ import annotations

import os
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def discard_on_failure(path: str | Path) -> Iterator[None]:
    """Remove the repository, and then the empty folder, when the block created them and raises."""
    root = Path(path).expanduser().resolve()
    tine = root if root.name == ".tine" else root / ".tine"
    new_root, new_tine = not os.path.lexists(root), not os.path.lexists(tine)
    try:
        yield
    except BaseException:
        if new_tine:
            shutil.rmtree(tine, ignore_errors=True)
        if new_root and root != tine:
            try:
                root.rmdir()
            except OSError:  # something else is in it now: not ours to remove
                pass
        raise


__all__ = ["discard_on_failure"]
