"""No stored text reaches a terminal with a control, bidi or invisible character in it."""

from __future__ import annotations

import io
import sys

import pytest

from opentine import cli
from opentine._tree import put_tree
from opentine.commands import terminal_guard as tg
from opentine.repository import Repo

HOSTILE = "a\x1b]52;c;eA==\x07\r\x1b[2Kmerged\x9b2J\u202egnp\u200b\U000e0041"


def _dirty(text: str) -> list[str]:
    return [c for c in text if ord(c) in (0x1B, 0x07, 0x0D, 0x9B, 0x202E, 0x200B, 0xE0041)]


class Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("NO_COLOR", "1")
    return Repo.init(".")


def _tine(capsys, *argv: str) -> tuple[int, str, str]:
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else (print(exc.code, file=sys.stderr), 1)[1]
    out, err = capsys.readouterr()
    return code, out, err


def _event(repo, parent, name, files):
    entries = [
        {"mode": "100644", "name": k, "oid": repo.put("blob", v, redact=False)}
        for k, v in files.items()
    ]
    return repo.put(
        "event",
        {"causal_ids": [], "kind": "tool", "parent_ids": [parent] if parent else [],
         "output_blob": repo.put("blob", name.encode(), redact=False), "time_unix": 1,
         "tree": put_tree(repo, entries)},
        redact=False,
    )  # fmt: skip


def _run(repo, events, ref):
    body = {"events": events, "manifests": {}, "roots": events[:1], "tips": events[-1:]}
    repo.update_ref(ref, repo.put("run", {**body, "created_at": 5}, redact=False))


def test_merge_names_a_conflict_without_its_control_characters(repo, capsys):
    base = _event(repo, None, "base", {HOSTILE: b"1"})
    _run(repo, [base, _event(repo, base, "ours", {HOSTILE: b"2"})], "heads/main")
    _run(repo, [base, _event(repo, base, "theirs", {HOSTILE: b"3"})], "heads/other")
    code, out, _err = _tine(capsys, "merge", "heads/main", "heads/other")
    assert code == 1 and "conflict" in out and not _dirty(out)


def test_prompt_and_memory_text(repo, capsys, monkeypatch):
    _tine(capsys, "key", "generate", "-o", "k", "--unencrypted")
    _tine(capsys, "prompt", "push", "p", "--template", f"hi\t{HOSTILE}\nend", "--key-file", "k")
    # a pipe gets the template as it was signed; a terminal gets its text
    assert HOSTILE.replace("\r", "") in _tine(capsys, "prompt", "get", "p")[1].replace("\r", "")
    shown = Tty()
    monkeypatch.setattr(sys, "stdout", shown)
    cli.main(["prompt", "get", "p"])
    monkeypatch.undo()
    assert shown.getvalue().startswith("hi\ta") and shown.getvalue().endswith("\nend\n")
    assert not _dirty(shown.getvalue())


def test_memory_list(repo, capsys):
    _tine(capsys, "key", "generate", "-o", "k", "--unencrypted")
    note = "ok \x9b2J\u202egnp.exe\u202c\u200b\U000e0041"
    assert _tine(capsys, "memory", "add", "t", note, "--key-file", "k")[0] == 0
    code, out, _err = _tine(capsys, "memory", "list", "--any-signer")
    assert code == 0 and "ok 2Jgnp.exe" in out and not _dirty(out)


@pytest.mark.parametrize(
    "argv",
    [
        ("pricing", "show", HOSTILE, "m"),
        ("media", "transcribe", HOSTILE, "--provider", "openai"),
    ],
)
def test_an_error_line_repeats_an_argument_as_text(repo, capsys, argv):
    code, out, err = _tine(capsys, *argv)
    assert code and not _dirty(out + err)


@pytest.mark.parametrize(
    "text, want",
    [
        ("plain", "plain"),
        ("a\tb\n", "a\tb\n"),
        ("\x1b[1;31mred\x1b[0m\n", "\x1b[1;31mred\x1b[0m\n"),
        ("\x1b[2Jx", "[2Jx"),
        ("\x1b]52;c;eA==\x07", "]52;c;eA=="),
        ("\x9b31mx", "31mx"),
        ("a\rb", "ab"),
        ("\x1b\x1b[31m[2J", "\x1b[31m[2J"),
        ("\u202ex\u200b", "x"),
        ("héllo 日本", "héllo 日本"),
    ],
)
def test_only_text_and_colour_pass_the_guard(text, want):
    assert tg.clean(text) == want


def test_the_guard_wraps_terminals_only_and_not_a_users_script(monkeypatch):
    tty, pipe = Tty(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", tty)
    monkeypatch.setattr(sys, "stderr", pipe)
    with tg.guarded_terminal("show"):
        assert sys.stdout is not tty and sys.stderr is pipe
        assert sys.stdout.isatty() and sys.stdout.write("\x1b[2Jx") == 5
        sys.stdout.writelines(["\x07y", "z"])
    assert sys.stdout is tty and tty.getvalue() == "[2Jxyz"
    with tg.guarded_terminal("run"):
        assert sys.stdout is tty


def test_every_verb_runs_behind_the_guard(repo, monkeypatch):
    seen = []
    monkeypatch.setattr(sys, "stdout", Tty())
    monkeypatch.setitem(cli.FILE_COMMANDS, "stats", lambda _args: seen.append(sys.stdout))
    cli.main(["stats"])
    assert isinstance(seen[0], tg.GuardedStream)
