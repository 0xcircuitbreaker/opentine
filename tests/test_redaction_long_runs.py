"""Long runs of token-like text are redacted without reading them once per start."""

from __future__ import annotations

import pytest

from opentine.redact.shapes import TOKEN_SHAPES
from opentine.redaction import redact_text
from tests.pattern_starts import reaching

TAIL = ".eyJzdWIiOiIxIn0.c2lnbmF0dXJl"


@pytest.mark.parametrize("unit", ["eyJ-", "-eyJa", "eyJ-_"])
def test_a_run_of_token_starts_is_not_read_again_from_each_one(unit):
    text = (unit * 1_000 + "eyJhbGciOiJIUzI1NiJ9" + TAIL).encode()
    # Only the starts in the last 256 characters may read to the dot, not all 1,000.
    assert 1 <= reaching(TOKEN_SHAPES, text) <= 70
    assert TOKEN_SHAPES.search(text[: -len(TAIL)]) is None


@pytest.mark.parametrize(
    "head",
    [
        "eyJhbGciOiJIUzI1NiJ9",
        "eyJ" + "aB3_" * 2_000,  # a long header (x5c)
        "eyJ" + "aB-3" * 2_000,
        "eyJhbGci-eyJhbGciOiJI",  # the header holds the prefix again
        "eyJhbGciOiJI-eyJab",  # too short after it: the first start is the token
    ],
)
def test_tokens_are_still_redacted(head):
    for before in ("", "x-", "token=", "a_b-"):
        assert redact_text(f"say {before}{head}{TAIL} now").endswith("[REDACTED] now")
        assert head not in redact_text(f"say {before}{head}{TAIL} now")
