"""Invalid-choice errors, ``tine export KIND`` and the global ``--writer-format``."""

from __future__ import annotations

import json
import re

import pytest

from opentine import _key_hygiene, cli
from opentine.commands.aliases import table
from opentine.commands.registry import EXPORT_KINDS
from opentine.repo import Repo


def _error(argv: list[str], capsys) -> str:
    capsys.readouterr()
    with pytest.raises(SystemExit) as exited:
        cli.main(argv)
    assert exited.value.code == 2
    return capsys.readouterr().err.strip().splitlines()[-1]


@pytest.fixture(autouse=True)
def _room(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


@pytest.mark.parametrize(
    ("argv", "hint"),
    [
        (["shwo", "r"], "`tine show`"),
        (["witnes"], "`tine trust witness`"),  # a removed spelling is never suggested
        (["gcc"], "`tine repo storage gc`"),  # nor an alias
        (["trust", "witnes"], "`tine trust witness`"),
        (["repo", "storage", "fsk"], "`tine repo storage fsck`"),
        (["export", "r", "--format", "aitf"], "'atif'"),
    ],
)
def test_an_invalid_choice_names_the_nearest_canonical_spelling(argv, hint, capsys):
    line = _error(argv, capsys)
    assert f"did you mean {hint}?" in line and "choose from" in line


def test_a_choice_nothing_is_near_gets_no_hint(capsys):
    assert "did you mean" not in _error(["zzzzzz"], capsys)


@pytest.mark.parametrize("path", [(), ("repo",), ("share",), ("trust",), ("eval",)])
def test_an_invalid_choice_lists_canonical_names_only(path, capsys):
    line = _error([*path, "zzzzzz"], capsys)
    listed = set(re.findall(r"'([^']+)'", line.split("choose from", 1)[1]))
    aliases = {row.old[-1] for row in table() if row.old[:-1] == path}
    assert listed and listed.isdisjoint(aliases)


#: Kinds that are another command's verb too, and named by it.
SHOWN = {"inspect": "eval inspect export", "oms": "oms"}


@pytest.mark.parametrize("lead", [[], ["--no-compress"], ["--writer-format", "4"]])
@pytest.mark.parametrize("kind", sorted(EXPORT_KINDS))
def test_every_export_kind_reaches_its_parser(kind, lead, capsys):
    with pytest.raises(SystemExit) as exited:
        cli.main([*lead, "export", kind, "--help"])
    assert exited.value.code == 0
    usage = capsys.readouterr().out.split("\n")[0]
    assert usage.startswith(f"usage: tine {SHOWN.get(kind, f'export {kind}')} [-h]")


def test_a_group_spelling_works_after_a_root_option():
    _, args = cli.parse(["--no-compress", "repo", "storage", "du", "--by", "ref"])
    assert (args.command, args.by, args.no_compress) == ("du", "ref", True)


def test_export_help_lists_the_kinds(capsys):
    with pytest.raises(SystemExit):
        cli.main(["export", "--help"])
    out = capsys.readouterr().out
    assert all(re.search(rf"^  {re.escape(kind)} ", out, re.M) for kind in EXPORT_KINDS)


def test_a_format_typed_as_a_kind_and_a_kind_typed_as_a_format(capsys):
    line = _error(["export", "atif", "run.tine", "-o", "x"], capsys)
    assert "did you mean `tine export run.tine --format atif`?" in line
    line = _error(["export", "atif", "-o", "x.json", "--force", "run.tine"], capsys)
    assert "did you mean `tine export run.tine --format atif`?" in line  # not -o's value
    assert "did you mean `tine export RUN --format otlp`?" in _error(["export", "otlp"], capsys)
    for argv in (["export", "r", "--format", "slsa"], ["export", "r", "--format=slsa"]):
        assert "did you mean `tine export slsa ...`?" in _error(argv, capsys)


def test_the_export_hint_is_json_under_json(capsys):
    with pytest.raises(SystemExit):
        cli.main(["export", "atif", "run.tine", "--json"])
    error = json.loads(capsys.readouterr().out)["error"]
    assert error["code"] == "usage" and "--format atif" in error["message"]


def test_a_run_named_like_a_kind_or_a_format_is_still_a_run(tmp_path):
    for word in ("html", "slsa", "atif"):
        (tmp_path / word).write_bytes(b"{}")
        assert cli.parse(["export", word])[1].run_id == word


def test_a_folder_named_like_a_kind_is_a_run_only_if_it_is_a_repository(tmp_path):
    """``tine export evidence RUN -o evidence`` makes such a folder, and has to work twice."""
    (tmp_path / "evidence").mkdir()
    args = cli.parse(["export", "evidence", "run.tine", "-o", "evidence"])[1]
    assert args.command == "evidence" and args.out == "evidence"
    Repo.init(tmp_path / "evidence")
    assert cli.parse(["export", "evidence"])[1].run_id == "evidence"


def test_messages_name_the_flags_help_shows(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("OPENTINE_KEY_PASSPHRASE", "pw")
    (tmp_path / "bad.key").write_text("no key", encoding="utf-8")
    (tmp_path / "m").write_text("model", encoding="utf-8")
    with pytest.raises(SystemExit):
        cli.main(["oms", "sign", "m", "--key-file", "bad.key"])
    assert "--key-file" in capsys.readouterr().err
    _key_hygiene.warn_weak_hmac(b"a" * 32, "h.key")
    assert "tine keygen --hmac --output FILE" in capsys.readouterr().err


@pytest.mark.parametrize("flags", [["--writer-format", "4"], ["--format", "4"], ["--for-legacy"]])
def test_every_spelling_of_the_writer_format(flags, capsys):
    assert cli.parse([*flags, "ls"])[1].write_format == 4
    assert "was removed in 0.99.16" in _error([*flags, "witness"], capsys)


def test_only_writer_format_is_listed(capsys):
    usage = cli._build_parser().format_usage()
    assert "--writer-format" in usage and "--for-legacy" not in usage
    assert not re.search(r"--format\b", usage)
