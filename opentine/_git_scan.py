"""Searching git output of any size for a pattern, without holding it in memory.

:func:`opentine._git_link.git` refuses output over its size limit. A checkout's
whole message history can be larger than that, and only the ids in it matter.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import threading
from pathlib import Path

from opentine._git_link import GitLinkError, git_binary
from opentine.tools._git_guard import HARDENED_CONFIG, git_env

CHUNK = 1024 * 1024
#: Carried from one chunk to the next: longer than any match, so none is cut in two.
OVERLAP = 256


def git_matches(
    cwd: Path | str, pattern: re.Pattern[bytes], *args: str, timeout: float = 600.0
) -> set[bytes]:
    """Every distinct match of *pattern* (shorter than :data:`OVERLAP`) in git's stdout."""
    attributes = ("-c", f"core.attributesFile={os.devnull}")
    command = [git_binary(), *HARDENED_CONFIG, *attributes, *args]
    found: set[bytes] = set()
    with tempfile.TemporaryFile() as errors:
        try:
            process = subprocess.Popen(
                command, cwd=str(cwd), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=errors, env=dict(git_env(os.environ)),
            )  # fmt: skip
        except OSError as exc:
            raise GitLinkError(f"git {args[0]} failed: {exc}") from None
        timer = threading.Timer(timeout, process.kill)
        timer.daemon = True
        timer.start()
        with process:
            try:
                tail = b""
                while chunk := process.stdout.read(CHUNK):
                    data = tail + chunk
                    found.update(pattern.findall(data))
                    tail = data[-OVERLAP:]
            except BaseException:
                process.kill()
                raise
            finally:
                timer.cancel()
        if process.returncode != 0:
            errors.seek(0)
            detail = errors.read(65536).decode("utf-8", "replace").strip().splitlines()
            raise GitLinkError(detail[-1][:300] if detail else f"git exited {process.returncode}")
    return found


__all__ = ["CHUNK", "OVERLAP", "git_matches"]
