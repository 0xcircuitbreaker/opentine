"""Home paths, addresses and logins at the start of a line of captured output.

Stored output is JSON, and JSON inside JSON for tool results, so the line break
before them is an escape (``\\n``), not a character.
"""

from __future__ import annotations

import json
import time

import pytest

from opentine.redact.publish import scrub_bytes, scrub_text

BREAKS = ["\n", "\r\n", "\t", "\x1b[32m", "\x1b[1;31m", "\x1b[0m\x1b[K"]
PERSONAL = {
    "/home/alice/app": "<HOME>/app",
    "/Users/alice": "<HOME>",
    "C:\\Users\\alice\\app": "<HOME>\\app",
    "~/app": "<HOME>/app",
    "alice@example.com": "<EMAIL>",
    "alice@build.example.com:srv": "<USER>@build.example.com:srv",
}


def nested(value: str, depth: int) -> str:
    for _ in range(depth):
        value = json.dumps({"out": value})
    return value


@pytest.mark.parametrize("depth", [0, 1, 2, 3])
@pytest.mark.parametrize("start", BREAKS)
@pytest.mark.parametrize("text", PERSONAL)
def test_a_line_start_hides_nothing_and_json_stays_json(text: str, start: str, depth: int) -> None:
    body = nested(f"ok{start}{text}{start}end", depth)
    clean, counts = scrub_bytes(body.encode(), login="alice")
    value = clean.decode()
    for _ in range(depth):
        value = json.loads(value)["out"]
    assert value == f"ok{start}{PERSONAL[text]}{start}end"
    assert sum(counts.values()) == 1


def test_a_json_escaped_slash_is_a_slash() -> None:
    assert scrub_text(r'{"cwd":"\/home\/alice\/app"}', login=None)[0] == r'{"cwd":"<HOME>\/app"}'


@pytest.mark.parametrize("text", [r"a\nb", "x\ufdd0\\ny", r"s/\n/home/", r"\new\table", "\\\\n"])
def test_text_without_a_home_is_unchanged(text: str) -> None:
    assert scrub_text(text, login="alice") == (text, {})


def test_every_marker_in_use_leaves_the_text_alone() -> None:
    text = "".join(map(chr, range(0xFDD0, 0xFDF0))) + "\\n plain"
    assert scrub_text(text, login=None)[0] == text


def test_long_runs_of_backslashes_take_linear_time() -> None:
    started = time.perf_counter()
    scrub_text("\\" * 200_000 + "x", login="alice")
    assert time.perf_counter() - started < 5
