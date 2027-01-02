"""Whether a sed script runs a program or touches a file (``e``, ``r``, ``w``, ``s///e``).

The script is read the way sed reads it, so an address in any spelling (``\\,x,``,
``/a/,/b/``, ``0~2``, ``/x/I``) does not hide the command after it. A script sed itself
refuses to read runs nothing. Some versions of sed read on where another stops (``pw out``),
so by default text after a whole command counts as the next one.
"""

from __future__ import annotations

import re

_BLANK = re.compile(r"[\s;]*")
# One address without its regular expression: a line, ``$``, ``first~step``, ``+N``, ``~N``.
_LINE = re.compile(r"\s*(?:[+~]?\d+(?:~\d+)?|\$)")
_AFTER = re.compile(r"\s*(?:,\s*)?(?:!\s*)*")
_TEXT = re.compile(r"(?:\\.|[^\\\n])*", re.DOTALL)
_LABEL = re.compile(r"[^\S\n]*[^\s;]*")
_NUMBER = re.compile(r"[^\S\n]*\d*")
_BRACKET = re.compile(r"\[\^?\]?(?:\[([.:=]).*?\1\]|[^\]])*\]", re.DOTALL)
# What GNU sed allows after a command that takes no more text.
_END = re.compile(r"[^\S\n]*(?:[;\n#}]|$)")
_TOUCHES = frozenset("erRwW")


class _Unreadable(ValueError):
    """Not a script: sed stops before it runs any of it."""


def _part(script: str, at: int, end: str, brackets: bool) -> int:
    """The index after the next *end* that is not escaped (or, in a pattern, in ``[...]``)."""
    while at < len(script):
        if script[at] == end:
            return at + 1
        if brackets and script[at] == "[" and (found := _BRACKET.match(script, at)):
            at = found.end()
        else:
            at += 2 if script[at] == "\\" else 1
    raise _Unreadable


def _addresses(script: str, at: int, brackets: bool) -> int:
    """The index of the command after its addresses."""
    while at < len(script):
        here = at
        at = _AFTER.match(script, at).end()  # type: ignore[union-attr]  # matches anywhere
        if found := _LINE.match(script, at):
            at = found.end()
        elif script[at : at + 1] == "/":
            at = _part(script, at + 1, "/", brackets)
        elif script[at : at + 1] == "\\" and at + 1 < len(script):
            at = _part(script, at + 2, script[at + 1], brackets)
        elif at == here:
            break
        else:
            continue
        while script[at : at + 1] in ("I", "M", " ", "\t"):
            at += 1
    return at


def _substitution(script: str, at: int, brackets: bool) -> tuple[bool, int]:
    """``(runs or writes, index after it)`` of an ``s`` or ``y`` whose delimiter is at *at*."""
    if at >= len(script):
        raise _Unreadable
    end = script[at]
    at = _part(script, _part(script, at + 1, end, brackets), end, False)
    while at < len(script) and (script[at].isalnum() or script[at] in " \t"):
        if script[at] in "ew":
            return True, at
        at += 1
    return False, at


def _touches(script: str, brackets: bool, exact: bool) -> bool:
    at = 0
    while True:
        at = _BLANK.match(script, at).end()  # type: ignore[union-attr]  # matches anywhere
        at = _addresses(script, at, brackets)
        if at >= len(script):
            return False
        command, at = script[at], at + 1
        if command in _TOUCHES:
            return True
        if command in "sy":
            found, at = _substitution(script, at, brackets and command == "s")
            if found and command == "s":
                return True
        elif command in "aic":
            at = _TEXT.match(script, at).end()  # type: ignore[union-attr]  # matches anywhere
        elif command == "#":
            at = script.find("\n", at) % (len(script) + 1)
        elif command in ":btTv":
            at = _LABEL.match(script, at).end()  # type: ignore[union-attr]  # matches anywhere
        elif command in "lLqQ":
            at = _NUMBER.match(script, at).end()  # type: ignore[union-attr]  # matches anywhere
        elif command not in "{}=dDgGhHnNpPxzF":
            raise _Unreadable
        if exact and command not in "{#:aic" and not _END.match(script, at):
            raise _Unreadable


def touches(script: str, *, exact: bool = False) -> bool:
    """Whether *script* holds a command that runs a program or reads or writes a file.

    With *exact*, text that GNU sed would refuse is no script: for an argument that is a
    file name unless the script was looked for in the wrong place.
    """
    for brackets in (True, False):  # some versions of sed do not skip ``[/]``
        try:
            if _touches(script, brackets, exact):
                return True
        except _Unreadable:
            continue
    return False


# Options that take no value of their own, in every sed that has them.
_BARE = re.compile(
    r"-[nErsuz]+|--(?:quiet|silent|regexp-extended|separate|unbuffered|null-data|posix|debug"
    r"|sandbox|follow-symlinks)"
)
_SCRIPT = re.compile(r"(?:-[nErsuz]*e|--e[a-z]*=?)(.*)", re.DOTALL)
_PLAIN = re.compile(r"(?!-)[\w@%+=:,./~ ()\[\]-]+")


def file_names(args: list[str]) -> set[int]:
    """Where in *args* plain file names stand that no version of sed reads as a script.

    That is after the script, when every option so far is known: another one could take the
    next argument as its value, and then the script would be somewhere else.
    """
    found: set[int] = set()
    seen = value = ended = False  # the script was there; the next argument is a script; ``--``
    for index, arg in enumerate(args):
        if value:
            value, seen = False, True
        elif arg == "--" and not ended:
            ended = True
        elif arg.startswith("-") and arg != "-" and not ended:
            if script := _SCRIPT.fullmatch(arg):
                value = not script[1]
                seen = seen or not value
            elif not _BARE.fullmatch(arg):
                break
        elif not seen:
            seen = True
        elif _PLAIN.fullmatch(arg):
            found.add(index)
    return found


__all__ = ["file_names", "touches"]
