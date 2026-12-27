"""Live ``--json`` output for the commands that print one JSON object per line.

``run_with_json`` holds a command's stdout until it ends, so that an error is the
only thing a script reads. A command that follows events (``tine log -f``,
``tine repo op watch``, a fan-out's status) has to answer while it runs instead.
"""

from __future__ import annotations

import argparse
import io
import json


def streams(args: argparse.Namespace) -> bool:
    """Whether this invocation prints JSON lines as they happen (``log`` only with ``-f``)."""
    lines = getattr(args, "json_lines", False) and getattr(args, "follow", True)
    return bool(lines or getattr(args, "parallel", None) or args.command == "fan-out")


def _is_object(line: str) -> bool:
    try:
        return isinstance(json.loads(line), dict)
    except ValueError:
        return False


class JsonLines(io.StringIO):
    """Pass each finished JSON object on at once; what is left is the value."""

    def __init__(self, target) -> None:
        super().__init__()
        self.target = target

    def write(self, text: str) -> int:
        *done, rest = (self.getvalue() + text).split("\n")
        ready = [line for line in done if _is_object(line)]
        held = [line for line in done if not _is_object(line)]
        self.seek(0)
        self.truncate()
        super().write("".join(line + "\n" for line in held) + rest)
        if ready:
            self.target.write("".join(line + "\n" for line in ready))
            self.target.flush()
        return len(text)
