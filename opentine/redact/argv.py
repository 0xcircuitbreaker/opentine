"""A secret in an argument list, where its flag is the element before it.

``["curl", "-u", "bob:PW"]`` and ``["tool", "--password", "PW"]`` hold a secret no
element shows alone. :func:`redact_argv` applies the command-line rules of
``redact.flags`` and ``redact.forms`` across elements: a credential flag hides the
element after it, ``-u``/``--user`` the part after the colon, and the password
option of a program that has one (``sshpass -p``, ``redis-cli -a``) its value.
Standard library only.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from opentine.redact.flags import FLAG_NAMES

_R = "[REDACTED]"
_FLAG = re.compile(r"(?i)-{1,2}(?:" + FLAG_NAMES.decode("ascii") + r")")
_USER = re.compile(r"-u|--(?:proxy-)?user|-U")
_PAIR = re.compile(r"(?!\d+:\d+$)([^:\s/]{1,256}:)(?!//)(.+)", re.DOTALL)
#: Program name -> its option that takes a password as the next element.
_PROGRAMS = {"sshpass": "-p", "redis-cli": "-a", "docker": "-p", "podman": "-p"}
#: ... and the ones whose option holds it in the same element (``-pPW``).
_ATTACHED = {"sshpass": "-p", "mysql": "-p", "mysqldump": "-p", "mysqladmin": "-p",
             "mariadb": "-p"}  # fmt: skip


def _program(part: str) -> str:
    return re.split(r"[/\\]", part)[-1].lower().removesuffix(".exe")


def redact_argv(raw: Sequence[Any], clean: list[Any]) -> list[Any]:
    """*clean* (each element of *raw* redacted alone) with what only the list shows removed."""
    if len(raw) < 2 or not all(isinstance(part, str) for part in raw):
        return clean
    out, program, login = list(clean), "", False
    for index, part in enumerate(raw):
        before = raw[index - 1] if index else ""
        name = _program(part)
        if name in _PROGRAMS or name in _ATTACHED:
            program, login = name, name not in ("docker", "podman")
            continue
        login = login or part == "login"
        if _FLAG.fullmatch(before) and part and not part.startswith("-"):
            out[index] = _R
        elif _USER.fullmatch(before) and (pair := _PAIR.fullmatch(part)):
            out[index] = pair[1] + _R
        elif login and before == _PROGRAMS.get(program):
            out[index] = _R
        elif len(part) > 2 and not part.startswith("--") and part[:2] == _ATTACHED.get(program):
            out[index] = part[:2] + _R
        elif part.startswith("-u") and (pair := _PAIR.fullmatch(part[2:])):
            out[index] = "-u" + pair[1] + _R
    return out


__all__ = ["redact_argv"]
