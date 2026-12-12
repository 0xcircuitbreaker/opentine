"""The alias table (opentine/commands/aliases.py) is safe to move commands with.

* every alias row parses, old and canonical spelling, to one handler with one
  Namespace, and every command has exactly one canonical spelling;
* every permanent argv parses to a real handler and never warns;
* the argv the installed git hooks run is permanent (grepped from the templates);
* a flag a later batch adds cannot collide on the legacy or v3 parse path;
* ``tine help --json`` publishes the table.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import pytest

from opentine import cli
from opentine.commands import aliases, groups, help_json, registry

# Sample arguments after the canonical spelling, for verbs with required ones.
TAILS: dict[str, list[str]] = {
    "agent actions": ["r1"], "blame": ["f.py"], "repo archive": ["create", "a.tar"],
    "trust attest": ["r1", "--signer", "s", "--claim", "c"], "agent audit": ["--policy", "p"],
    "repo storage compress": ["a"], "repo pack": ["--output", "o"],
    "trust evaluate": ["r1", "--evaluator", "e", "--score", "1"],
    "repo integrate plugin": ["export", "d", "--repo", "r"],
    "plugins export": ["d", "--repo", "r"], "pricing reprice": ["r1"], "hook": ["install"],
    "migrate": ["r1"], "repo reset": ["heads/x", "r1"], "clone": ["origin", "p"],
    "share link create": ["r1"], "share link revoke": ["s1"],
    "export": ["slsa", "r1"], "remote remove": ["origin"], "agent touched": ["--path", "a"],
    "promote": ["r1"], "hub export": ["--format", "eee"],
    "hub delist-verdict": ["V", "--reason", "r"], "sign": ["r1"], "trust verify-tag": ["t1"],
    "repo worktree": ["list"],
    # CLI layout batch 3.
    "repo cherry-pick": ["r1:1", "--onto", "r2"], "repo context": ["e1"], "repo tag": ["r1"],
    "repo hold": ["list"], "repo object": ["o1"], "repo storage retention": ["show"],
    "agent why": ["f.py:1"], "agent experts": ["a.py"], "trust custody": ["log"],
    "trust keyless": ["verify", "r1", "--fulcio-root", "f", "--rekor-key", "k"],
    "trust scitt": ["verify", "r1", "--key", "k"], "trust provenance": ["verify", "r1"],
    "share publish": ["hf", "r1", "--dataset", "d"], "share tenant": ["export", "--out", "o"],
    "trust timestamp": ["data", "r1"], "trust verify-report": ["data", "r1"],
    "trust witness": ["vkey", "--key", "k", "--name", "n"], "fork --onto": ["m", "r1"],
    # CLI layout batch 4.
    "eval score": ["r1", "--evaluator", "e", "--score", "1"],
    "eval judge": ["agreement", "--queue", "q"], "eval label": ["next", "n", "--reviewer", "r"],
    "eval inspect": ["verify", "l"], "eval auditor": ["check"], "study experiment": ["check", "m"],
    "study reproduce": ["x", "--sample", "1", "--key", "k"], "study uplift": ["suite", "s"],
    "study elicit": ["report"], "study sabotage": ["report"], "safety case": ["list"],
    "safety threshold": ["list"], "safety tripwire": ["list"], "safety organism": ["status"],
    "safety oversight": ["queue"], "safety containment": ["violations", "r1"],
    "safety integrity": ["check", "r1"], "safety interp": ["list"], "safety monitor": ["stops"],
    "safety incident": ["list"], "safety compliance": ["list"],
    "safety audit-kit": ["verify", "k"], "export bom": ["r1", "--format", "cyclonedx"],
    "export evidence": ["r1", "--out", "d"], "export html": ["r1"],
    # CLI layout batch 5: hidden repo plumbing.
    "repo show": ["heads/main"], "repo diff": ["a", "b"], "repo verify": ["heads/main"],
    "repo fork": ["heads/main", "--from-event", "ev", "--ref", "heads/f"],
    "repo resume": ["heads/main", "--ref", "heads/r"],
}  # fmt: skip
# Rows whose canonical spelling carries a renamed flag: the old spelling's own tail.
OLD_TAILS: dict[str, list[str]] = {"rebase": ["--onto-model", "m", "r1"]}
_NOISE = {"tine_argv", "group_handler"}
# Same-parser aliases that record which spelling was typed (pinned by the compat table).
_TYPED = {("remote", "rm"): "remote_action"}

# Flags a later batch adds (proposal §2/§6), and every parser that spells the
# command on the legacy and the v3 path. Each must be free there today.
PLANNED_FLAGS: dict[str, tuple[str, ...]] = {
    "--events": ("log", "ls", "repo-log", "cherry-pick", "pick"),
    # `rebase` becomes `fork --onto`; rebase keeps its own `--onto-model`, so the
    # rewrite must map that flag rather than add `--onto` to rebase's parser.
    "--onto": ("fork", "repo-fork"),
}


@pytest.fixture
def plain(tmp_path, monkeypatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(cli, "RUNS_DIR", Path(".tine_runs"))
    return tmp_path


def _resolve(argv: list[str]):
    parser, args = cli.parse(argv)
    handler, args, _via = cli.resolve(parser, args)
    assert handler is not None, argv
    assert handler is not groups.cmd_group, argv
    state = {k: v for k, v in vars(args).items() if k not in _NOISE and not k.endswith("_command")}
    return f"{handler.__module__}:{handler.__qualname__}", state


def _sub(parser: argparse.ArgumentParser) -> argparse._SubParsersAction:
    return next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))


@pytest.mark.parametrize("row", aliases.table(), ids=lambda r: " ".join(r.old))
def test_every_alias_reaches_its_canonical_handler(row, plain) -> None:
    tail = TAILS.get(" ".join(row.new), [])
    old_tail = OLD_TAILS.get(" ".join(row.old), tail)
    (old_h, old_s), (new_h, new_s) = _resolve([*row.old, *old_tail]), _resolve([*row.new, *tail])
    if key := _TYPED.get(row.old):
        assert (old_s.pop(key), new_s.pop(key)) == (row.old[-1], row.new[-1])
    assert (old_h, old_s) == (new_h, new_s)


def test_one_canonical_spelling_per_command() -> None:
    rows = aliases.table()
    olds = [row.old for row in rows]
    assert len(olds) == len(set(olds)), "a spelling is an alias twice"
    assert {row.new for row in rows}.isdisjoint(olds), "a canonical spelling is also an alias"
    for row in rows:
        assert re.fullmatch(r"0\.\d+(\.\d+)?", row.since), row
        assert not (row.deprecated and row.permanent), row


@pytest.mark.parametrize("argv", aliases.PERMANENT_ARGV, ids=" ".join)
def test_permanent_argv_resolves_and_never_warns(argv, plain, capsys, monkeypatch) -> None:
    monkeypatch.delenv("OPENTINE_NO_DEPRECATION", raising=False)
    _resolve(list(argv))
    err = capsys.readouterr().err
    assert "deprecated" not in err and "is now" not in err
    assert aliases.deprecated_row(list(argv)) is None


def test_deprecated_rows_match_the_policy_table() -> None:
    doc = Path(__file__).parents[1].joinpath("docs", "DEPRECATION.md").read_text("utf-8")
    for row in aliases.table():
        if row.deprecated:
            assert f"`tine {' '.join(row.old)}" in doc, row
    # The single-word fallback stays frozen (tests/test_deprecations.py): it is exactly
    # the pre-layout (0.85) rows; layout rows are multi-word and never join it, because
    # a bare `tine share` or `tine remote` is canonical.
    frozen = {row.old[0] for row in aliases.table() if row.deprecated and row.since == "0.85"}
    assert set(registry.DEPRECATED) == frozen
    layout = {row.old for row in aliases.table() if row.deprecated and row.since == "0.99.9"}
    assert layout == {old for old, since in aliases.DEPRECATED_SINCE.items() if since == "0.99.9"}


def test_the_installed_hooks_call_only_permanent_argv() -> None:
    root = Path(aliases.__file__).parents[1]
    called = set()
    for path in sorted(root.rglob("*.py")):
        for match in re.finditer(r"-m opentine\.cli ([a-z][a-z -]*)", path.read_text("utf-8")):
            called.add(tuple(match.group(1).split()))
    assert called >= {("git", "trailers"), ("git", "share-line"), ("git", "push-runs")}
    heads = {entry[:2] for entry in aliases.PERMANENT_ARGV}
    assert {argv[:2] for argv in called} <= heads, called


def test_old_spelling_notice_names_the_canonical_one(capsys, monkeypatch) -> None:
    monkeypatch.delenv("OPENTINE_NO_DEPRECATION", raising=False)
    groups.notice(["plugin", "export", "d"])
    assert "`tine plugins export`" in capsys.readouterr().err
    groups.notice(["plugins", "export", "d"])
    groups.notice(["plugin", "--help"])  # not the deprecated row: `plugin export`
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("flag", sorted(PLANNED_FLAGS))
def test_a_planned_flag_does_not_collide(flag) -> None:
    sub = _sub(cli._build_parser())
    for verb in PLANNED_FLAGS[flag]:
        parser = sub.choices[verb]
        for action in parser._actions:
            for option in action.option_strings:
                # Equal, or an abbreviation argparse would accept for either.
                assert not (option.startswith(flag) or flag.startswith(option + "-")), (
                    verb,
                    option,
                )


def test_switch_flags_are_not_flags_of_the_verb_they_leave() -> None:
    sub = _sub(cli._build_parser())
    for path, switches in registry.SWITCHES.items():
        source = registry.GROUPS[path[0]][1][path[1:]]
        options = {o for a in sub.choices[source[0]]._actions for o in a.option_strings}
        assert options.isdisjoint(switches), path


def test_help_json_names_one_canonical_and_its_aliases() -> None:
    tree = help_json.help_tree(cli._build_parser())
    nodes = {node["name"]: node for node in tree["commands"]}
    assert nodes["gc"]["canonical"] == "repo storage gc" and nodes["gc"]["aliases"] == ["gc"]
    assert nodes["blame"]["canonical"] == "blame" and "agent blame" in nodes["blame"]["aliases"]
    assert nodes["run"]["canonical"] == "run" and nodes["run"]["aliases"] == []
    rows = {row["alias"]: row for row in tree["aliases"]}
    want = {"canonical": "key lint", "since": "0.85", "deprecated": True, "permanent": False}
    assert rows["keys lint"] == {"alias": "keys lint", **want}
    assert len(rows) == len(aliases.table())


@pytest.mark.parametrize("argv", [["export", "slsa", "r1"], ["export", "test-result", "e"]])
def test_the_canonical_export_spelling_never_warns(argv, plain, capsys, monkeypatch) -> None:
    # `tine export VERB` is rewritten to `tine exports VERB` before parsing; the
    # notice must see the argv as typed, not the rewritten deprecated spelling.
    monkeypatch.delenv("OPENTINE_NO_DEPRECATION", raising=False)
    cli.parse(argv)
    assert "is now" not in capsys.readouterr().err
    cli.parse(["exports", *argv[1:]])
    assert "`tine exports` is now `tine export`" in capsys.readouterr().err


def test_export_words_reach_the_old_verbs_unless_a_file_is_so_named(plain, capsys, monkeypatch):
    monkeypatch.delenv("OPENTINE_NO_DEPRECATION", raising=False)
    assert cli.parse(["export", "html", "r1"])[1].command == "view"
    assert cli.parse(["export", "bom", "n", "--format", "spdx"])[1].command == "bom"
    assert "is now" not in capsys.readouterr().err
    cli.parse(["view", "r1"])
    assert "`tine view` is now `tine export html`" in capsys.readouterr().err
    cli.parse(["bom", "export", "n", "--format", "spdx"])  # permanent: frozen argv
    assert capsys.readouterr().err == ""
    (plain / "html").write_text("{}", "utf-8")
    assert cli.parse(["export", "html"])[1].command == "export"


def test_export_words_keep_a_run_stored_under_that_id(plain):
    """`tine export html` exported `.tine_runs/html.tine` before batch 4; it still does."""
    (plain / ".tine_runs").mkdir(exist_ok=True)
    (plain / ".tine_runs" / "html.tine").write_text("{}", "utf-8")
    assert cli.parse(["export", "html"])[1].command == "export"
    assert cli.parse(["export", "bom", "n", "--format", "spdx"])[1].command == "bom"
