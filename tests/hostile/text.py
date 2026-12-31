"""The hostile text, the planted secrets, and what may not reach a terminal."""

from __future__ import annotations

import re

#: A clipboard write, a clear, colour, bidi and invisible characters, a C1 CSI, CR and BS.
ESC = "\x1b]52;c;cHduZWQ=\x07\x1b[2J\x1b[31mPWN\x1b[0m\u202eltr\u2066x\u200b\U000e0041\x9b31m\r\x08"
PLANTED = {
    "env": "sk-ant-api03-FAKEENVFAKEENVFAKEENVFAKEENV0001",
    "token": "faketokenFAKETOKENfaketoken0002",
    "outside": "OUTSIDE-SECRET-LINE-0003-abcdefghijkl",
    "hmac": "5ec4e7a1" * 8,
}
_HIDDEN = {0x061C, 0x200B, 0x200E, 0x200F, 0xFEFF}
_HIDDEN |= {*range(0x202A, 0x202F), *range(0x2066, 0x206A), *range(0xE0000, 0xE0080)}
_COLOUR = re.compile(r"\x1b\[[0-9;:]*m")


def dangerous(text: str) -> list[str]:
    """The characters of *text* a terminal acts on or hides; colour alone is fine."""
    found = set()
    for c in set(_COLOUR.sub("", text)):
        o = ord(c)
        if (o < 32 and c not in "\n\t") or 127 <= o <= 159 or o in _HIDDEN:
            found.add(hex(o))
    return sorted(found)
