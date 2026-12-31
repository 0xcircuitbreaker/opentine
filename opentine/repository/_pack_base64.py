"""The one base64 spelling of an object in a TINEPACK3 manifest."""

from __future__ import annotations

import base64
import re
from typing import Any

#: Python before 3.13 lets extra padding through ``b64decode(validate=True)``, so a pack
#: would be read or refused depending on the interpreter.
_SPELLING = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")


def packed_bytes(text: Any) -> bytes:
    if type(text) is not str or not _SPELLING.fullmatch(text):
        raise ValueError("entry data is not base64")
    return base64.b64decode(text, validate=True)
