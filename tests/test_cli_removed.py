"""0.99.16 removed the pre-1.0 legacy CLI spellings (docs/DEPRECATION.md §5.3).

Every removed spelling fails with exit 2 and one usage line naming its canonical
replacement (``tine-cli-error-1`` under ``--json``), and the replacement parses.
The removed spellings are listed nowhere a user discovers commands.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from opentine import cli, schemas
from opentine.commands.help_json import help_tree
from opentine.commands.registry import advanced
from opentine.commands.removed import INTERNAL, REMOVED, match, message

ROOT = Path(__file__).resolve().parents[1]
CASES = sorted(REMOVED.items())


@pytest.fixture(autouse=True)
def _empty_cwd(tmp_path, monkeypatch):
    import opentine.commands.common as common

    monkeypatch.chdir(tmp_path)
    # cli.main sets the shared runs directory; restore it for later tests.
    monkeypatch.setattr(common, "RUNS_DIR", common.RUNS_DIR)


@pytest.mark.parametrize(("old", "new"), CASES, ids=[" ".join(old) for old, _ in CASES])
def test_a_removed_spelling_fails_with_usage_naming_the_replacement(old, new, capsys) -> None:
    with pytest.raises(SystemExit) as human:
        cli.main([*old, "x"])
    assert human.value.code == 2
    captured = capsys.readouterr()
    lines = [line for line in captured.err.splitlines() if line.strip()]
    assert lines == [f"tine: error: {message(old, new)}"]
    assert f"use `tine {' '.join(new)}`" in lines[0] and captured.out == ""

    with pytest.raises(SystemExit) as machine:
        cli.main([*old, "x", "--json"])
    assert machine.value.code == 2
    document = json.loads(capsys.readouterr().out)
    assert schemas.validate(document, "tine-cli-error-1")[1] == []
    assert document["error"]["code"] == "usage" and document["error"]["exit_code"] == 2
    assert f"tine {' '.join(new)}" in document["error"]["message"]


@pytest.mark.parametrize(("old", "new"), CASES, ids=[" ".join(old) for old, _ in CASES])
def test_the_replacement_is_a_live_spelling(old, new, capsys) -> None:
    assert match(list(new)) is None
    with pytest.raises(SystemExit) as shown:
        cli.main([*(w for w in new if not w.startswith("-")), "--help"])
    assert shown.value.code == 0
    assert "was removed" not in capsys.readouterr().err


def test_a_global_flag_does_not_hide_a_removed_spelling(capsys) -> None:
    with pytest.raises(SystemExit) as exited:
        cli.main(["--fips", "witness", "serve"])
    assert exited.value.code == 2
    assert "use `tine trust witness`" in capsys.readouterr().err


# argparse reaches the verb past an abbreviated root flag, `--` and an unknown
# leading option, so the removal check must too (red-team finding 1, 7).
BYPASSES = [
    ["--", "repo-log"],
    ["--", "repo-log", "--json"],
    ["--no-comp", "view", "--json", "nosuchrun"],
    ["--fip", "witness", "--help"],
    ["--fip", "repo-log"],
    ["--forma", "5", "witness", "--help"],
    ["--format=5", "--for-leg", "migrate-v3", "--help"],
    ["--no-c", "keys", "lint", "--help"],
    ["--fips", "--", "rebase", "r1", "--onto-model", "m"],
    ["--json", "witness"],
    ["--json", "view", "--help"],
    ["--json", "repo-log"],
]


@pytest.mark.parametrize("argv", BYPASSES, ids=" ".join)
def test_no_leading_word_hides_a_removed_spelling(argv, capsys) -> None:
    with pytest.raises(SystemExit) as exited:
        cli.main(argv)
    assert exited.value.code == 2
    captured = capsys.readouterr()
    assert "was removed in" in captured.err + captured.out


@pytest.mark.parametrize("argv", [["-V", "witness"], ["--help", "repo-log"]], ids=" ".join)
def test_help_and_version_before_a_removed_verb_still_answer(argv, capsys) -> None:
    with pytest.raises(SystemExit) as exited:
        cli.main(argv)
    assert exited.value.code == 0
    assert "was removed" not in capsys.readouterr().err


HELP_TOPICS = [
    (["help", "remote", "rm"], "tine remote remove"),
    (["help", "keys", "lint"], "tine key lint"),
    (["help", "op", "log"], "tine repo op log"),
    (["help", "share", "create"], "tine share link create"),
    (["help", "trust", "keygen"], "tine key generate"),
    (["help", "evidence", "export"], "tine export evidence"),
    (["help", "--json", "witness"], "tine trust witness"),
    (["help", "--json", "feed", "hub"], "tine hub verdicts"),
]


@pytest.mark.parametrize(("argv", "new"), HELP_TOPICS, ids=[" ".join(a) for a, _ in HELP_TOPICS])
def test_help_on_any_removed_spelling_names_the_replacement(argv, new, capsys) -> None:
    with pytest.raises(SystemExit) as exited:
        cli.main(argv)
    assert exited.value.code == 2
    captured = capsys.readouterr()
    if "--json" in argv:
        document = json.loads(captured.out)
        assert document["error"]["code"] == "usage"
        assert f"use `{new}`" in document["error"]["message"]
    else:
        assert f"use `{new}`" in captured.err


LISTINGS = [
    (["feed", "--help"], ("hub", "report", "export")),
    (["evidence", "--help"], ("export",)),
]


@pytest.mark.parametrize(("argv", "gone"), LISTINGS, ids=[a[0] for a, _ in LISTINGS])
def test_usage_lists_no_removed_subcommand(argv, gone, capsys) -> None:
    with pytest.raises(SystemExit):
        cli.main(argv)
    out = capsys.readouterr().out
    listed = set(re.search(r"\{([^}]*)\}", out).group(1).split(","))
    assert listed and listed.isdisjoint(gone)
    assert not [line for line in out.splitlines() if line.split()[:1] in ([g] for g in gone)]


def test_an_invalid_choice_lists_no_internal_verb(capsys) -> None:
    with pytest.raises(SystemExit) as exited:
        cli.main(["bogus"])
    assert exited.value.code == 2
    error = capsys.readouterr().err
    choices = error.split("choose from", 1)[1].split(")", 1)[0]
    listed = {name.strip(" '\n") for name in choices.split(",")}  # quoted on some Pythons only
    assert "run" in listed and listed.isdisjoint(INTERNAL)


def test_fork_takes_the_onto_model_spelling_its_help_shows() -> None:
    _parser, args = cli.parse(["fork", "r1", "--onto-model", "m"])
    assert args.command == "rebase" and args.onto_model == "m"
    _parser, args = cli.parse(["fork", "r1", "--onto-model=m"])
    assert args.command == "rebase" and args.onto_model == "m"


def test_help_on_a_removed_verb_names_the_replacement(capsys) -> None:
    with pytest.raises(SystemExit) as exited:
        cli.main(["help", "repo-log"])
    assert exited.value.code == 2
    assert "use `tine repo log`" in capsys.readouterr().err


def _words(node: dict, path: tuple[str, ...] = ()):
    here = (*path, node["name"])
    yield here
    for child in node["subcommands"]:
        yield from _words(child, here)


def test_help_json_and_help_all_list_no_removed_spelling(capsys) -> None:
    parser = cli._build_parser()
    tree = help_tree(parser)
    paths = [p for command in tree["commands"] for p in _words(command)]
    assert [p for p in paths if p in REMOVED or p[0] in INTERNAL] == []
    assert {row["alias"] for row in tree["aliases"]}.isdisjoint(" ".join(old) for old in REMOVED)
    assert {row["spelling"] for row in tree["removed"]} == {" ".join(old) for old in REMOVED}
    sub = next(a for a in parser._actions if a.__class__.__name__ == "_SubParsersAction")
    assert INTERNAL.isdisjoint(advanced(sub.choices))
    # A group word documents the parser it reaches: `trust witness` has `serve`.
    trust = next(c for c in tree["commands"] if c["name"] == "trust")
    witness = next(c for c in trust["subcommands"] if c["name"] == "witness")
    assert "serve" in {c["name"] for c in witness["subcommands"]}


def test_the_cli_reference_names_no_removed_spelling() -> None:
    text = (ROOT / "docs" / "CLI-REFERENCE.md").read_text("utf-8")
    spelled = "|".join(re.escape(" ".join(old)) for old in sorted(REMOVED, key=len, reverse=True))
    found = re.findall(rf"`tine ({spelled})(?=[ `])", text)
    assert found == []


def test_the_witness_container_runs_the_canonical_spelling() -> None:
    entry = (ROOT / "deploy" / "witness" / "entrypoint.sh").read_text("utf-8")
    assert "trust witness serve" in entry
    assert not re.search(r"set -- witness\b", entry)


def test_the_witness_image_installs_a_published_release_with_the_canonical_spelling() -> None:
    from opentine import __version__

    containerfile = (ROOT / "deploy" / "witness" / "Containerfile").read_text("utf-8")
    pinned = re.search(r"ARG OPENTINE_VERSION=(\S+)", containerfile).group(1)
    version = tuple(int(part) for part in pinned.split("."))
    # `tine trust witness serve` exists since 0.99.10; an unreleased pin cannot build.
    assert (0, 99, 10) <= version <= tuple(int(part) for part in __version__.split("."))
    # A --build-arg below 0.99.10 fails the build instead of the entrypoint.
    assert "tine trust witness serve --help" in containerfile
    operating = (ROOT / "docs" / "witness" / "OPERATING.md").read_text("utf-8")
    assert set(re.findall(r"opentine-witness:(\S+)", operating)) == {pinned}
