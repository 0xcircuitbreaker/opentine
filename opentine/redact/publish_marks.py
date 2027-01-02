"""Where a home path or an address can start, for :mod:`opentine.redact.publish`.

Stored output is JSON, so a line break is the two characters ``\\n`` and the ``n`` would
read as part of the word after it. The same holds for a ``\\u0000`` or ``\\x07``, a
terminal code, the sign of a diff line, a compiler flag (``-I/home/...``), the ``a/`` of
a diff header, the host of a ``file:`` link and a percent escape. The functions here put a
marker behind each, a character the text does not hold, and the patterns then see a start.

After a backslash the reading is not always certain: in JSON inside JSON ``\\\\n`` is a
line break, in JSON it is a backslash and an ``n``. It is read as the line break, so of
``CORP\\\\nina@example.com`` the ``n`` stays. The recorder's own login is looked for in the
unmarked text first (:func:`login_after_backslash`) and goes whole.

Every pattern reads a text in one pass: a run of backslashes is entered at its start only,
and the other repeats are bounded.
"""

from __future__ import annotations

import re

#: Unicode noncharacters: never text, no word character.
_MARKS = [chr(code) for code in range(0xFDD0, 0xFDF0)]
MARKS = "\ufdd0-\ufdef"
AT = r"(?:@|＠|\\+(?:u0040|u[fF]{2}20|x40)|%40)"

_SLASH = r"(?:\\*/|%2[Ff])"
_RUN = r"(?<!\\)\\+"
_ESC = r"(?:\x1b|" + _RUN + r"(?:u001[bB]|x1[bB]|033|e))"
_PATH_NEXT = r"(?=" + _SLASH + r"|~|[A-Za-z](?::|%3[Aa])[\\/%])"
_ESCAPE = re.compile(
    _ESC + r"(?:\[[0-?]*[ -.]*[@-Z^-~]"  # a colour or cursor code
    r"|[()*+#%][0-9A-Z]"  # a character set, as ``tput sgr0`` prints it
    r"|[0-9=>A-Za-z]" + _PATH_NEXT + r")"
    + "|" + _RUN + r"(?:[nrtbf]|u(?!0040|[fF]{2}20)[0-9A-Fa-f]{4}|x(?!40)[0-9A-Fa-f]{2}"
    r"|(?:[av]|[0-7]{1,3})" + _PATH_NEXT + r")"
)  # fmt: skip
#: A diff header, whose ``a/`` and ``b/`` stand before the path. ``a/home/page.py`` is as
#: likely a file of a folder ``home``, so a header's home needs a path inside it.
_HEADER = re.compile(
    r"(?<![^\r\n\"'`" + MARKS + r"])[+ -]?(?:--- |\+\+\+ |diff --git |Binary files )"
    r"(?:[^\r\n\\" + MARKS + r"]|\\{1,16}[/\"]){1,8192}"
)
_SIDE = re.compile(
    r"(?<=[ \"])[abciow](?=(?:\\*/(?:var|mnt\\*/[A-Za-z]|[A-Za-z]|cygdrive\\*/[A-Za-z]))?"
    r"\\*/(?:home|Users)\\*/[^\\/\s\"'`]+\\*/)"
)
#: A sign at the start of a line or word, or a flag with its path attached.
_START = re.compile(
    r"(?<![^\x00-\x20\x7f\s\"'`=:,;(\[{<>|&" + MARKS + r"])(?:"
    r"[+-]{0,3}-(?:[A-Za-z]|isystem|iquote|idirafter|include|isysroot)" + _PATH_NEXT
    + r"|[+-]{1,3}(?![+-]))"
)  # fmt: skip
#: ``file://host`` and ``vscode://file``. The ``f`` may be read as an escape: ``\file:``.
_FILE = r"f[" + MARKS + r"]?ile:(?:\\*/){2}"
_LINK = re.compile(
    r"(?i:" + _FILE + r"(?:(?!wsl)[a-z0-9._-]{1,255})?|:(?:\\*/){2}file)(?=\\*/)"
)  # fmt: skip
#: ``%3A`` stays with a drive letter, and ``%2F``, ``%5C`` and ``%40`` are parts of a path
#: or an address. ``%3A%2F%2F%2F`` is the start of an encoded ``file:///``.
_PERCENT = re.compile(
    r"%3[Aa]%2[Ff]%2[Ff](?=%2[Ff])|(?:(?<![A-Za-z])|(?<=\w[A-Za-z]))%3[Aa]"
    r"|%3[Aa](?=%2[Ff](?:home|root)\b)"
    r"|%(?!40|2[Ff]|5[Cc]|3[Aa])[0-9A-Fa-f]{2}"
)
_PERCENT_ALL = re.compile(r"%(?!40)[0-9A-Fa-f]{2}")


def free_marks(text: str) -> tuple[str, str]:
    """Two characters *text* does not hold, or ``("", "")``: then nothing can be marked."""
    free = [mark for mark in _MARKS if mark not in text][:2]
    return (free[0], free[1]) if len(free) == 2 else ("", "")


def mark_starts(text: str, mark: str) -> str:
    """*text* with *mark* behind everything but a percent escape that a start can follow."""

    def after(match: re.Match[str]) -> str:
        return match.group(0) + mark

    if "\\" in text or "\x1b" in text:
        text = _ESCAPE.sub(after, text)
    if "--- " in text or "+++ " in text or "diff --git " in text or "Binary files " in text:
        text = _HEADER.sub(lambda header: _SIDE.sub(after, header.group(0)), text)
    if "://" in text or "/\\" in text:
        text = _LINK.sub(after, text)
    return _START.sub(after, text) if "-" in text or "+" in text else text


def mark_percent(text: str, mark: str, *, address: bool = False) -> str:
    """*text* with *mark* behind each percent escape a path, or an *address*, can follow."""
    if "%" not in text:
        return text
    pattern = _PERCENT_ALL if address else _PERCENT
    return pattern.sub(lambda match: match.group(0) + mark, text)


def login_after_backslash(login: str, in_json: bool) -> re.Pattern[str]:
    """``CORP\\\\<login>@host``: group 1 is the backslashes.

    In JSON an odd run ends in an escape (``\\\\t`` and ``omas``), which is another name.
    """
    run = r"(?<!\\)((?:\\\\)+)" if in_json else r"(?<!\\)(\\+)"
    return re.compile(run + re.escape(login) + AT + r"(?=[A-Za-z0-9])")


__all__ = ["AT", "MARKS", "free_marks", "login_after_backslash", "mark_percent", "mark_starts"]
