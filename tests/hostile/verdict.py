"""What a hostile case is flagged for.

``TRACEBACK``, ``CRASH`` (an exception class that is a bug, not a refusal), ``HANG``,
``EXIT`` (a status outside the documented 0 to 6), ``TERMINAL`` (control, bidi or invisible
characters on stdout or stderr), ``SECRET`` (a planted secret in the output), ``OUTSIDE``
(a file created or changed outside the working directory) and ``NOTJSON`` (``--json``
output that is not JSON).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from tests.hostile.text import SECRETS, dangerous

BUGS = frozenset(
    "TypeError AttributeError IndexError KeyError RecursionError UnboundLocalError AssertionError "
    "ZeroDivisionError NameError MemoryError StopIteration ImportError error OverflowError "
    "ModuleNotFoundError ArithmeticError DecimalException InvalidOperation LookupError".split()
)


def digest(root: Path) -> dict[str, str]:
    """Every name below *root* with its content, link target and mode."""
    out = {}
    for folder, names, files in os.walk(root):
        for path in (Path(folder, n) for n in (*names, *files)):
            mode = oct(path.lstat().st_mode)
            if path.is_symlink():
                mode += "->" + os.readlink(path)
            elif path.is_file():
                mode += hashlib.sha256(path.read_bytes()).hexdigest()
            out[path.relative_to(root).as_posix()] = mode
    return out


def changed(before: dict[str, str], after: dict[str, str]) -> list[str]:
    return sorted(k for k in {*before, *after} if before.get(k) != after.get(k))


def is_json(text: str) -> bool:
    try:
        json.loads(text)
        return True
    except ValueError:
        pass
    try:
        return all(json.loads(line) is not None for line in text.splitlines() if line.strip())
    except ValueError:
        return False


def flags(argv, code, stdout, stderr, exceptions, *, server=False, secrets=()) -> list[str]:
    """The flags of one finished case; *code* None means it had to be stopped."""
    out = []
    if code is None and not server:
        out.append("HANG")
    if "Traceback (most recent call last)" in stderr:
        out.append("TRACEBACK")
    for name, where, said in map(json.loads, exceptions.splitlines()):
        worded = name == "KeyError" and " " in said  # a sentence, not a missing key
        if name in BUGS and not worded:
            out.append(f"CRASH:{name}@{''.join(where)}")
    if code is not None and code not in range(7):
        out.append(f"EXIT:{code}")
    for name, text in (("stdout", stdout), ("stderr", stderr)):
        if bad := dangerous(text):
            out.append(f"TERMINAL:{name}:{','.join(bad)}")
    planted = {**SECRETS, **dict(secrets)}
    out += [f"SECRET:{k}" for k, value in planted.items() if value in stdout + stderr]
    if "--json" in argv and code is not None and not server and not is_json(stdout):
        out.append("NOTJSON")
    return out
