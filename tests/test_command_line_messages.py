"""Refusals say what is wrong and what to do."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opentine import Run, RunStatus, StepKind, cli
from opentine.repo import Repo


@pytest.fixture(autouse=True)
def here(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    return work


@pytest.fixture
def tine(capsys):
    def call(*argv: object) -> tuple[int, str, str]:
        code = 0
        try:
            cli.main([str(word) for word in argv])
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else int(bool(exc.code))
        said = capsys.readouterr()
        return code, said.out, said.err

    return call


def _run(name: str = "a", steps: int = 3, **given) -> Run:
    run = Run(id=name, user_prompt=name, **given)
    for index in range(steps):
        run.add_step(StepKind.tool, {"name": "sh", "arguments": {"c": f"{name} {index}"}})
    run.status = RunStatus.completed
    return run


# --- lookups ------------------------------------------------------------------


def test_an_unknown_run_or_ref_says_how_to_list_them(tine):
    code, _, err = tine("show", "deadbeef")
    assert code == 3 and "Run not found: deadbeef (`tine log --all`" in err
    tine("init")
    code, _, err = tine("repo", "show", "main")
    assert code == 2 and "invalid ref name: 'main' (a ref is spelled like `heads/main`)" in err
    for argv in (("repo", "log", "heads/main"), ("trust", "promote", "heads/main", "--name", "p")):
        code, _, err = tine(*argv)
        assert code == 3 and "a new repository has none until `tine record`" in err, argv
    code, out, _ = tine("repo", "show", "main", "--json")  # the message itself is unchanged
    assert json.loads(out)["error"]["message"].endswith("invalid ref name: 'main'")


def test_show_of_a_repository_folder_is_not_called_damaged(tine):
    tine("init")
    code, _, err = tine("show", ".")
    assert code == 3 and "Run not found: ." in err
    Repo.open(".").put_run(_run(), ref="heads/main")
    code, out, _ = tine("show", ".")
    assert code == 0 and "sh(c=a 0)" in out and "assurance" not in out
    shown = json.loads(tine("show", ".", "--json")[1])
    assert "integrity failed" not in json.dumps(shown)


def test_repo_refuses_a_file(tine):
    tine("init")
    Path("notes.txt").write_text("x\n", encoding="utf-8")
    _run().save("a.tine")
    for argv in (("import", "a.tine"), ("migrate", "heads/main")):
        code, _, err = tine(*argv, "--repo", "notes.txt")
        assert code == 2 and "--repo notes.txt is a file, not a repository folder" in err
    assert not Repo.open(".").list_refs()


# --- options, steps and files -------------------------------------------------


def test_an_unknown_option_shows_its_own_command_and_the_nearest_option(tine):
    _run().save("a.tine")
    code, _, err = tine("show", "a.tine", "--cots")
    assert code == 2 and "usage: tine show" in err
    assert "unrecognized arguments: --cots (did you mean --cost?)" in err
    code, _, err = tine("show", "a.tine", "--hepl")
    assert code == 2 and "(did you mean --help?)" in err
    code, _, err = tine("share", "remote", "ls", "--repo", "../alice")
    assert code == 2 and "unrecognized arguments: --repo" in err and "did you mean" not in err
    code, _, err = tine("repo", "log", "--zzzzzz")
    assert code == 2 and "usage: tine repo log" in err and "did you mean" not in err


def test_a_citation_of_a_repository_run_says_it_needs_a_file(tine):
    tine("init")
    Repo.open(".").put_run(_run(), ref="heads/main")
    code, _, err = tine("export", "heads/main", "--format", "citation", "--output", "c.cff")
    assert code == 1 and not Path("c.cff").exists()
    assert "--format citation needs a .tine file; heads/main is a repository run" in err
    code, _, err = tine("export", "heads/nope", "--format", "citation", "--output", "c.cff")
    assert code == 3 and "Run not found: heads/nope" in err


def test_an_unknown_step_says_which_there_are(tine):
    _run().save("a.tine")
    code, _, err = tine("fork", "a.tine", "--from-step", "zz")
    assert code == 1
    assert err.strip() == "Unknown step ref: 'zz' (use 0-2, or a step id from `tine show`)"


def test_a_folder_is_not_an_output_file(tine):
    _run().save("a.tine")
    for argv in (("export", "a.tine", "--output"), ("fork", "a.tine", "--from-step", 1, "--save")):
        code, _, err = tine(*argv, ".", "--force")
        assert code == 1 and ". is a folder, not a regular file; give a file name" in err, argv


def test_run_says_it_takes_a_python_script(tine):
    _run().save("a.tine")
    Path("notes.txt").write_text("x\n", encoding="utf-8")
    code, _, err = tine("run", "a.tine")
    assert code == 1 and "a.tine is a run file, not a script: use `tine show`" in err
    code, _, err = tine("run", "notes.txt")
    assert code == 1 and "notes.txt is not a Python script" in err


@pytest.mark.parametrize("version", ["4", "5"])
def test_migrate_names_the_format_the_file_has(tine, version, monkeypatch):
    monkeypatch.setenv("OPENTINE_FORMAT", version)
    _run().save("a.tine")
    for extra in ((), ("--to", "2")):
        code, out, _ = tine("migrate", "a.tine", *extra)
        assert code == 0 and f"already format v{version} (tine-artifact/{version})" in out
    row = json.loads(tine("migrate", "a.tine", "--json")[1])
    assert (row["from"], row["to"], row["changed"]) == (version, version, False)


def test_pricing_rules_are_written_in_words(tine):
    code, out, _ = tine("pricing", "show", "xai", "grok-4.5")
    assert code == 0 and "context rules: over 199999 input tokens: input x2" in out
    assert "Decimal" not in out and "{" not in out
