"""Home paths, addresses and logins where no word boundary shows their start.

Stored output is JSON, and JSON inside JSON for tool results, so the line break
before them is an escape (``\\n``), not a character.
"""

from __future__ import annotations

import json
import time

import pytest

from opentine import _bundle
from opentine.graph import Run, StepKind
from opentine.redact import derive
from opentine.redact.publish import scrub_bytes, scrub_text
from opentine.redact.publish_json import keep_json
from opentine.repository import Repo

BREAKS = ["\n", "\r\n", "\t", "\x1b[32m", "\x1b[1;31m", "\x1b[0m\x1b[K", "\0", "\x1b]0;t\x07",
          "\x1b[38:5:1m", "\x1b(B", "\n-", "\n+", "\\x00", "\\u003c"]  # fmt: skip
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


#: Each value, and what is left of it, at every depth of JSON.
CASES = [
    ("@@ -1 +1,2 @@\n-bob@example.com\n+ann@example.com\n Al",
     "@@ -1 +1,2 @@\n-<EMAIL>\n+<EMAIL>\n Al"),
    ("-bob@example.com", "-<EMAIL>"),
    ("cc:\n_ops.bob@example.com\t.a@example.com _b@example.com", "cc:\n<EMAIL>\t<EMAIL> <EMAIL>"),
    ("CORP\\tomas@laptop:~$ ls", "CORP\\<USER>@laptop:~$ ls"),
    ("CORP\\tomas@example.com", "CORP\\<USER>@example.com"),
    ("bob\\u0040example.com", "<EMAIL>"),
    ("HOME=/home/bob\0PWD=/home/bob/app\0", "HOME=<HOME>\0PWD=<HOME>/app\0"),
    ("\\0/home/bob \\a/home/bob \x1b7/home/bob", "\\0<HOME> \\a<HOME> \x1b7<HOME>"),
    ("--- a/home/bob/x\n+++ b/home/bob/x\n+~/x", "--- a<HOME>/x\n+++ b<HOME>/x\n+<HOME>/x"),
    ("diff --git a/home/bob/x b/home/bob/x", "diff --git a<HOME>/x b<HOME>/x"),
    ("cc -I/home/bob/inc -L/home/bob/lib -IC:\\Users\\bob\\i",
     "cc -I<HOME>/inc -L<HOME>/lib -I<HOME>\\i"),
    ("a%0A/home/bob/x a%20%2Fhome%2Fbob q=%22%2Fhome%2Fbob", "a%0A<HOME>/x a%20<HOME> q=%22<HOME>"),
    ("%0Abob@example.com bob%2Btag@example.com", "%0A<EMAIL> <EMAIL>"),
    ("file%3A%2F%2F%2Fhome%2Fbob C%3A%5CUsers%5Cbob", "file%3A%2F%2F<HOME> <HOME>"),
    ("file://laptop/home/bob/a vscode://file/home/bob/x", "file://laptop<HOME>/a vscode://file<HOME>/x"),
    ("/c/Users/bob/x /cygdrive/c/Users/bob", "<HOME>/x <HOME>"),
    ("\\\\wsl.localhost\\Ubuntu\\home\\bob\\x //wsl$/Ubuntu/home/bob", "<HOME>\\x <HOME>"),
]  # fmt: skip


@pytest.mark.parametrize("depth", [0, 1, 2, 3])
@pytest.mark.parametrize(("text", "expected"), CASES)
def test_each_kind_of_start(text: str, expected: str, depth: int) -> None:
    value = scrub_bytes(nested(text, depth).encode(), login="tomas")[0].decode()
    for _ in range(depth):
        value = json.loads(value)["out"]
    assert value == expected


@pytest.mark.parametrize("text", [
    "--- a/home/views.py", "my-app -v --all a-b", "https://gitlab.com/-/home/bob/x", "\\xc5~\\x1a",
    "/v2/Users/123", "https://example.com/c/Users/bob", "100%20off", "a/home/b/c", "+1 -2 ++i",
])  # fmt: skip
def test_ordinary_text_near_a_start_is_kept(text: str) -> None:
    assert scrub_text(text, login="tomas") == (text, {})


def test_an_escape_before_another_name_is_no_login() -> None:
    for at in ("@", "%40"):
        body = json.dumps({"o": f"a\tomas{at}laptop"}).encode()  # a tab and ``omas``
        assert scrub_bytes(body, login="tomas")[0] == body


def test_go_escapes_inside_captured_json() -> None:
    inner = r'{"author":"Ann \u003cann@example.com\u003e \u0027/home/bob/app\u0027"}'
    clean = json.loads(scrub_bytes(json.dumps({"o": inner}).encode(), login=None)[0])["o"]
    assert json.loads(clean) == {"author": "Ann <<EMAIL>> '<HOME>/app'"}


def test_json_that_would_stop_parsing_is_not_published() -> None:
    with pytest.raises(ValueError, match="does not parse"):
        keep_json(b'{"a":"b"}', b'{"a":"\\<EMAIL>"}')
    with pytest.raises(ValueError, match="collapsed distinct"):
        scrub_bytes(b'{"/home/a/x":1,"/home/b/x":2}', login=None)
    assert keep_json(b"not json", b"{") == b"{"
    assert keep_json(b'{"a":1}', b"") == b"{}" and keep_json(b"[1]", b"\n") == b"null"


def test_a_step_blob_stays_canonical_when_a_key_moves() -> None:
    body = b'{"/home/a/x":1,"/z":2}'
    assert scrub_bytes(body, login=None)[0] == b'{"/z":2,"<HOME>/x":1}'


def test_a_public_run_with_nul_separated_output_loads(tmp_path) -> None:
    repo = Repo.init(tmp_path / "a")
    run = Run(id="r", model_info="m", user_prompt="p")
    run.add_step(StepKind.tool, {"stdout": "ann@example.com\0bob@example.com\0/home/bob/x"})
    repo.put_run(run, ref="heads/main")
    oid = repo.list_refs()["heads/main"]
    data = derive.public_bundle(repo, "heads/main", oid, b"k" * 32, algorithm="hmac-sha256")
    target = Repo.init(tmp_path / "b")
    _bundle.unbundle(target, data, "public")
    found = target.load_run(_bundle.verify(data).redacted_public["public_run"])
    assert found.steps[0].inputs == {"stdout": "<EMAIL>\0<EMAIL>\0<HOME>/x"}


@pytest.mark.parametrize("unit", [
    "\\n", "%3A", "%2F", "file://a", "\n--- a/home/", "+-", " -I", "\x1b[0",
    "\\\\wsl$\\a", "\\u0040",
])  # fmt: skip
def test_hostile_runs_take_linear_time(unit: str) -> None:
    started = time.perf_counter()
    scrub_text(unit * (300_000 // len(unit)) + "!", login="alice")
    assert time.perf_counter() - started < 5
