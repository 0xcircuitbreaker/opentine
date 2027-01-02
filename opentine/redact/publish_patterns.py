"""The patterns of :mod:`opentine.redact.publish` (Unreleased).

Separators match ``/``, any run of backslashes (JSON-escaped, or JSON inside
JSON) and their URL encodings (``%2F``, ``%5C``); ``@`` also matches ``%40``,
the JSON escape ``\\u0040`` and the fullwidth ``＠``. A user segment never holds
``%``, so an encoded separator ends it.

Stored output is JSON, so a line break is the two characters ``\\n`` and the ``n``
would read as part of the word after it. :func:`mark_starts` puts a marker behind
each such escape, and behind a terminal colour code, before the patterns run.
"""

from __future__ import annotations

import re

_SL = r"(?:\\*/|%2[Ff])"
_SEP = r"(?:\\+|/|%2[Ff]|%5[Cc])"
_SEG = r"[^\\/\s\x1b\"'`:*?<>|,;()\[\]{}%&#]+"
_USER = r"(?:" + _SEG + r"(?: " + _SEG + r"){1,3}(?=" + _SEP + r")|" + _SEG + r")"
_END = r"(?=[/\\\s\x1b\"'`:,;)\]}%?&#]|$)"
_UNIX = (
    r"(?:(?<=file://)|(?<![\w.~/\\-]))(?:/var|/mnt/[A-Za-z]|/System/Volumes/Data)?"
    + _SL + r"(?:root|home" + _SL + _SEG + r"|Users" + _SL + _SEG + r")" + _END
)  # fmt: skip
_DRIVE = (
    r"(?<![\w])[A-Za-z](?::|%3[Aa])" + _SEP + r"(?i:users|documents and settings)"
    + _SEP + _USER + _END
)  # fmt: skip
_UNC = (
    r"(?<![\w\\])\\{2,}[^\\/\s\"'`:]+\\+(?:[^\\/\s\"'`$]+\$\\+)?"
    r"(?i:users|(?:home|homes|profiles)\$?)\\+" + _USER + _END
)
#: ``~/`` or ``~user/`` only, and only where a path can start (line start, space,
#: quote, ``=``, ``:``, an opening bracket, a shell operator ``<>|&``, a marker of
#: :func:`mark_starts`): a lone ``~`` and one inside an identifier, regex
#: or string (``foo#!~bar``) is content, not a home.
_TILDE = (
    r"(?<![^\s\"'`=:(\[{,;<>|&\ufdd0-\ufdef])"
    r"~(?:[a-z_][a-z0-9_-]{0,31})?(?=/|\\)"
)
PATH = re.compile("|".join((_UNIX, _DRIVE, _UNC, _TILDE)))

AT = r"(?:@|＠|\\u0040|%40)"
EMAIL = re.compile(
    r"(?<![\w.%+@/-])([A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9_-])?)" + AT
    + r"((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24}))"
    r"(?![\w-]|\.[A-Za-z0-9])(:)?"
)  # fmt: skip
#: The user of a URL's userinfo (``scheme://user[:password]@host``).
URL_USER = re.compile(r"(?<=://)([A-Za-z0-9._~!$+-]{1,64})(?=(?::[^\s@/]*)?" + AT + ")")


def login_at(login: str) -> re.Pattern[str]:
    """``<login>@host``: a prompt or an scp target naming this machine's login."""
    return re.compile(r"(?<![\w.%+-])" + re.escape(login) + AT + r"(?=[A-Za-z0-9])")


_ESCAPE = re.compile(
    r"(?:\x1b|(?<!\\)\\+(?:u001[bB]|x1[bB]|033|e))\[[0-9;?]*[A-Za-z]"  # a terminal code
    r"|(?<!\\)\\+[nrtbfv]"
)
#: Unicode noncharacters: never text, no word character, and kept apart from it.
_MARKS = [chr(code) for code in range(0xFDD0, 0xFDF0)]


def mark_starts(text: str) -> tuple[str, str]:
    """*text* with a marker behind each escape, and the marker to take out again.

    The marker is a character *text* does not hold; ``""`` when nothing was marked.
    """
    if "\\" not in text and "\x1b" not in text:
        return text, ""
    mark = next((mark for mark in _MARKS if mark not in text), "")
    return (_ESCAPE.sub(lambda match: match.group(0) + mark, text), mark) if mark else (text, "")


__all__ = ["AT", "EMAIL", "PATH", "URL_USER", "login_at", "mark_starts"]
