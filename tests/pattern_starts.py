"""Count the places in a text from which a pattern reads on to its end.

A pattern that may start at every character of a long run and reads the whole run each
time takes quadratic time. Putting what it looks for at the far end makes each of those
starts a match, so the count shows the repeated work without a clock.
"""

from __future__ import annotations

import re
from typing import Any


def reaching(pattern: re.Pattern[Any], text: Any) -> int:
    return sum(pattern.match(text, at) is not None for at in range(len(text)))
