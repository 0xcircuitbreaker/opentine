"""One name per flag: ``--key-file`` and ``-o/--output``; the old names still parse.

The lint walks every parser. A flag that takes a private key or an output path
under another name fails it, unless ``flag_names.KEPT`` or ``KEPT_EVERYWHERE``
says why the meaning differs.
"""

from __future__ import annotations

import re

import pytest

from opentine import cli
from opentine.commands import flag_names as fn
from opentine.commands.parser import _build_parser

#: Flags that look like a key file or an output path by name.
LOOKS_LIKE = re.compile(r"(^|-)key(-file)?$|(^|-)out(-file)?$|^--(dest|save|output-file)$")


@pytest.fixture(scope="module")
def parsers():
    return list(fn.walk(_build_parser()))


@pytest.fixture(scope="module")
def flags(parsers):
    """``(command, flag, action)`` for every flag name help shows."""
    return [(fn.command(p), name, action) for p in parsers for action in p._actions
            for name in action.option_strings]  # fmt: skip


def test_every_key_and_output_flag_has_its_canonical_name(flags):
    odd = sorted({f"{command} {name}" for command, name, action in flags
                  if action.nargs != 0 and LOOKS_LIKE.search(name) and name != fn.KEY_FILE
                  and f"{command} {name}" not in fn.KEPT
                  and name not in fn.KEPT_EVERYWHERE})  # fmt: skip
    assert not odd, f"spell these --key-file or --output, or say in KEPT why not: {odd}"


def test_every_kept_flag_exists_and_says_why(flags):
    shown = {f"{command} {name}" for command, name, _ in flags}
    names = {name for _, name, _ in flags}
    assert sorted(set(fn.KEPT) - shown) == [] and sorted(set(fn.KEPT_EVERYWHERE) - names) == []
    assert all(len(why) > 10 for why in (*fn.KEPT.values(), *fn.KEPT_EVERYWHERE.values()))


def test_output_has_its_short_form_everywhere(flags):
    for command, name, action in flags:
        if name == fn.OUTPUT:
            assert fn.OUTPUT_SHORT in action.option_strings, command


def test_old_names_reach_the_same_flag_and_are_hidden(parsers):
    hidden = 0
    for parser in parsers:
        for action in parser._actions:
            for old in getattr(action, "hidden_names", ()):
                hidden += 1
                assert parser._option_string_actions[old] is action
                assert old not in action.option_strings
                assert not re.search(rf"{old}(?![\w-])", parser.format_usage()), parser.prog
    assert hidden > 150  # every --key and --out there was


@pytest.mark.parametrize(
    ("command", "old", "new", "dest"),
    [
        (["keygen"], "--out", "--output", "out"),
        (["keygen"], "--out", "-o", "out"),
        (["keygen"], "--ou", "--output", "out"),  # an abbreviation of both spellings
        (["cost", "r"], "--sign-key", "--key-file", "sign_key"),
        (["cost", "r"], "--key", "--key-file", "sign_key"),
        (["export", "r"], "--ed25519-key-file", "--key-file", "ed25519_key_file"),
        (["export", "evidence", "r", "-o", "d"], "--sign", "--key-file", "sign"),
        (["pricing", "update", "c"], "--dest", "--output", "dest"),
        (["serve"], "--key", "--key-file", "key"),
        (["dataset", "materialize", "id"], "--out", "--output", "out"),  # a required flag
    ],
)
def test_both_spellings_parse_the_same(command, old, new, dest, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENTINE_NO_DEPRECATION", "1")
    before = cli.parse([*command, old, "X"])[1]
    after = cli.parse([*command, new, "X"])[1]
    assert getattr(after, dest) == "X"
    assert {**vars(before), "tine_argv": 0} == {**vars(after), "tine_argv": 0}


def test_an_unlisted_clash_is_an_error():
    parser = _build_parser().__class__(prog="tine clash")
    parser.add_argument("--key-file")
    parser.add_argument("--key")
    with pytest.raises(ValueError, match="KEPT"):
        fn.canonicalise_flags(parser)
