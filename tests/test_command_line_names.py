"""Names and paths a user has to hand work: refs in bisect, a worktree's path, a relative folder."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opentine import Run, RunStatus, StepKind, cli, to_otel_genai_document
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


def _stored(name: str) -> str:
    """A run imported under ``runs/DIGEST``; its run object id."""
    repo = Repo.open(".")
    oid = repo.put_run(_run(name)).run_id
    repo.update_ref(f"runs/{oid.rpartition(':')[2]}", oid)
    return oid


# --- bisect -------------------------------------------------------------------


def test_bisect_takes_refs_and_prefixes(tine):
    tine("init")
    oids = [_stored(name) for name in ("one", "two", "three")]
    refs = [f"runs/{oid.rpartition(':')[2]}" for oid in oids]
    code, _, err = tine(
        "bisect", "start", refs[2], oids[0][:30], "--runs", *refs, "--repo", "."
    )  # fmt: skip
    assert code == 0, err
    code, out, err = tine("bisect", "run", "--eval", "git --version", "--repo", ".")
    assert code == 0, err
    assert f"First bad run: {oids[2]}" in out


def test_bisect_says_which_run_it_cannot_find(tine):
    code, _, err = tine("bisect", "start", "nope", "nope2")
    assert code == 2 and err.strip() == "run not found: nope"
    tine("init")
    code, _, err = tine("bisect", "start", "heads/main", "tags/v1")
    assert code == 2 and "run not found: heads/main; pass --repo ." in err


def test_bisect_takes_the_digits_of_an_imported_run(tine):
    tine("init")
    oids = []
    for name in ("one", "two", "three"):
        Path("s.json").write_text(json.dumps(to_otel_genai_document(_run(name))), "utf-8")
        assert tine("import", "s.json", "--format", "otel-json", "--repo", ".")[0] == 0
        oids += set(Repo.open(".").list_refs().values()) - set(oids)
    good, middle, bad = (oid.rpartition(":")[2][:12] for oid in oids)
    for spelled in (good, f"run:{good}", f"run:sha256:{good}"):
        code, out, err = tine("bisect", "start", bad, spelled, "--runs", spelled, middle, bad,
                              "--repo", ".")  # fmt: skip
        assert code == 0 and oids[1] in out, err
    code, _, err = tine("bisect", "start", "", good, "--runs", good, bad, "--repo", ".")
    assert code == 2 and "run not found" in err  # every run starts with nothing


def test_bisect_takes_the_start_of_a_default_file_name(tine):
    names = [digit * 64 for digit in "abc"]
    Path(".tine_runs").mkdir()
    for name in names:
        _run(name).save(f".tine_runs/{name}.tine")
    good, middle, bad = (name[:12] for name in names)
    code, out, err = tine("bisect", "start", bad, good, "--runs", good, middle, bad)
    assert code == 0 and names[1] in out, err
    assert tine("bisect", "run", "--eval", "git --version")[0] == 0
    _run("abba").save(".tine_runs/abba.tine")
    code, _, err = tine("bisect", "start", bad, "ab", "--runs", "ab", bad)
    assert code == 0, err
    code, _, err = tine("bisect", "start", bad, "a", "--runs", "a", bad)
    assert code == 2 and "run not found: a" in err  # two runs


def test_bisect_says_when_a_name_can_be_no_ref(tine):
    tine("init")
    _stored("one")
    code, out, _ = tine("bisect", "start", "zz", "yy", "--repo", ".", "--json")
    error = json.loads(out)["error"]
    assert (code, error["reason"], error["message"]) == (2, "ref", "run not found: zz")


# --- worktree, stop channel, edited step ----------------------------------------


def test_a_worktree_is_removed_by_the_path_it_was_added_with(tine):
    tine("init")
    Repo.open(".").put_run(_run(), ref="heads/main")
    assert tine("repo", "worktree", "add", "../wt", "heads/main")[0] == 0
    code, _, err = tine("repo", "worktree", "remove", "../other")
    assert code == 1 and "`tine repo worktree list` shows the names" in err
    code, _, err = tine("repo", "worktree", "remove", "nope")
    assert code == 1 and "no worktree named 'nope'; `tine repo worktree list` shows" in err
    assert tine("repo", "worktree", "remove", "../wt")[0] == 0 and not Path("../wt").exists()


def test_a_relative_stop_channel_is_the_folder_it_names(tine):
    tine("init", "q")
    tine("init")
    for repo in ("q", "."):
        assert tine("stop", "init", "--channel", "ch", "--fleet", "f", "--repo", repo)[0] == 0
        code, out, _ = tine("stop", "status", "--repo", repo)
        assert code == 0 and "fleet f: ok" in out, out
    stored = json.loads(Path(".tine/stop-policy.json").read_text(encoding="utf-8"))
    assert stored["channel"] == "ch"  # relative to the repository, as it was typed


def test_an_edited_step_of_an_imported_run_is_named_as_saved(tine):
    Path("spans.json").write_text(json.dumps(to_otel_genai_document(_run())), encoding="utf-8")
    assert tine("import", "spans.json", "--format", "otel-json", "--save", "i.tine")[0] == 0
    code, out, err = tine(
        "fork", "i.tine", "--from-step", 1, "--set", "inputs.arguments.c=z",
        "--save", "e.tine", "--json",
    )  # fmt: skip
    assert code == 0, err
    saved = Run.load("e.tine")
    assert saved.steps[-1].inputs["arguments"]["c"] == "z"
    assert saved.metadata["edit"]["edited_step"] == saved.steps[-1].id
    assert json.loads(out)["edited_step"] == saved.steps[-1].id
    assert tine("fork", "e.tine", "--from-step", saved.steps[-1].id, "--save", "f.tine")[0] == 0


def test_the_tree_fork_prints_has_the_ids_of_the_saved_file(tine):
    Path("spans.json").write_text(json.dumps(to_otel_genai_document(_run())), encoding="utf-8")
    assert tine("import", "spans.json", "--format", "otel-json", "--save", "i.tine")[0] == 0
    code, out, err = tine("fork", "i.tine", "--from-step", 1, "--set", "inputs.arguments.c=z",
                          "--save", "e.tine")  # fmt: skip
    assert code == 0, err
    steps = Run.load("e.tine").steps
    assert all(f"{step.short_id} tool" in out for step in steps)
    assert f"Edited step -> {steps[-1].short_id}" in out
