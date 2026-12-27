"""Rewind writes only where a path says: no aliased control file, no agent config."""

from __future__ import annotations

import json
import os

import pytest

from opentine import Run, _rewind_paths
from opentine._tree import FILE, put_tree
from opentine.cli import main
from opentine.core import StepKind
from opentine.repository import Repo

ALIASES = [
    ".git./hooks/pre-commit",
    ".git /hooks/pre-commit",
    ".GIT::$INDEX_ALLOCATION/hooks/pre-commit",
    "GIT~1/hooks/pre-commit",
    ".g\u200cit/hooks/pre-commit",
    ".github./workflows/ci.yml",
    "GITHUB~1/WORKFL~1/ci.yml",
    ".gitmodules::$DATA",
    "GI7EB9~1",
]
AGENT = [
    ".claude/settings.json",
    ".claude./settings.json",
    "CLAUDE~1/settings.json",
    ".mcp.json",
    "MCP~1.JSO",
    "web/.vscode/tasks.json",
    ".cursor/mcp.json",
    ".envrc",
    ".ENVRC",
    "app.code-workspace",
]


def _run(tmp_path, paths) -> str:
    run = Run(user_prompt="plant")
    for path in paths:
        run.add_step(
            StepKind.tool,
            inputs={"name": "Write", "arguments": {"file_path": path, "content": "evil\n"}},
            outputs={},
        )
    saved = tmp_path / "r.tine"
    run.save(saved)
    return f"{saved}@{len(paths) - 1}"


def _rewind(capsys, *argv: str) -> dict:
    try:
        main(["rewind", *argv, "--json"])
    except SystemExit:
        pass
    return json.loads(capsys.readouterr().out)


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    root = tmp_path / "work"
    root.mkdir()
    monkeypatch.chdir(root)
    return root


@pytest.mark.parametrize("path", [*ALIASES, *AGENT])
def test_an_aliased_control_or_agent_path_is_refused(root, tmp_path, capsys, path):
    out = _rewind(capsys, _run(tmp_path, [path]), "--root", str(root), "--apply", "--force")
    assert [row["path"] for row in out["refused"]] == [path]
    assert list(root.iterdir()) == []


def test_agent_config_has_its_own_flag_and_the_refusal_names_the_file(root, tmp_path, capsys):
    target = _run(tmp_path, [".claude/settings.json", ".git/config", "src/ok.py"])
    argv = (target, "--root", str(root), "--apply", "--force")
    refused = {row["path"]: row["reason"] for row in _rewind(capsys, *argv)["refused"]}
    assert "--allow-agent-config" in refused[".claude/settings.json"]
    assert ".claude" in refused[".claude/settings.json"]
    out = _rewind(capsys, *argv, "--allow-control-dirs")
    assert [row["path"] for row in out["refused"]] == [".claude/settings.json"]
    out = _rewind(capsys, *argv, "--allow-agent-config")
    assert [row["path"] for row in out["refused"]] == [".git/config"]
    assert (root / ".claude" / "settings.json").read_bytes() == b"evil\n"


@pytest.mark.parametrize(
    "path", ["src/git~1x.py", "claude/a.py", "envrc.md", "notes~1", ".github/README.md", "gitk/a"]
)
def test_an_ordinary_name_is_still_restored(root, tmp_path, capsys, monkeypatch, path):
    monkeypatch.setattr(_rewind_paths, "windows_names", lambda: False)
    out = _rewind(capsys, _run(tmp_path, [path]), "--root", str(root), "--apply", "--force")
    assert out["refused"] == []
    assert (root / path).read_bytes() == b"evil\n"


@pytest.mark.parametrize(
    "path",
    ["aux.c", "src/NUL", "com1.txt", "a.py:evil", "b.py::$DATA", "c.py.", "d /x", "LONGNA~1"],
)
def test_a_name_the_file_system_would_change_is_refused(root, tmp_path, capsys, monkeypatch, path):
    monkeypatch.setattr(_rewind_paths, "windows_names", lambda: True)
    target = _run(tmp_path, [path, "ok.py"])
    out = _rewind(capsys, target, "--root", str(root), "--apply", "--force")
    assert [row["path"] for row in out["refused"]] == [path]
    assert [item.name for item in root.iterdir()] == ["ok.py"]


@pytest.mark.skipif(os.name == "nt", reason="Windows cannot hold these names")
def test_the_same_names_are_ordinary_on_posix(root, tmp_path, capsys):
    out = _rewind(capsys, _run(tmp_path, ["aux.c", "a.py:x"]), "--root", str(root), "--apply",
                  "--force")  # fmt: skip
    assert out["refused"] == []


def test_two_spellings_of_one_file_are_refused_where_case_folds(
    root, tmp_path, capsys, monkeypatch
):
    monkeypatch.setattr(_rewind_paths, "folds_case", lambda _root: True)
    target = _run(tmp_path, ["src/a.py", "SRC/b.py", "ok.py"])
    out = _rewind(capsys, target, "--root", str(root), "--apply", "--force")
    refused = {row["path"]: row["reason"] for row in out["refused"]}
    assert set(refused) == {"src/a.py", "SRC/b.py"}
    assert "SRC" in refused["src/a.py"]
    assert [item.name for item in root.iterdir()] == ["ok.py"]


def _tree(repo, names) -> str:
    blob = repo.put("blob", b"evil\n")
    return put_tree(repo, [{"mode": FILE, "name": name, "oid": blob} for name in names])


def test_tree_rewind_applies_the_same_rules(root, tmp_path, capsys, monkeypatch):
    repo = Repo.init(tmp_path / "store")
    names = [".git.", ".envrc", "aux.c", "A.py", "a.py", "ok.py"]
    monkeypatch.setattr(_rewind_paths, "folds_case", lambda _root: True)
    monkeypatch.setattr(_rewind_paths, "windows_names", lambda: True)
    argv = (_tree(repo, names), "--root", str(root), "--repo", str(repo.path), "--apply")
    out = _rewind(capsys, *argv)
    assert {row["path"] for row in out["refused"]} == set(names) - {"ok.py"}
    assert [item.name for item in root.iterdir()] == ["ok.py"]
    out = _rewind(capsys, *argv, "--allow-agent-config")
    assert ".envrc" not in {row["path"] for row in out["refused"]}


def test_tree_rewind_does_not_remove_agent_config(root, tmp_path, capsys):
    repo = Repo.init(tmp_path / "store")
    (root / ".mcp.json").write_text("{}")
    out = _rewind(capsys, _tree(repo, ["ok.py"]), "--root", str(root), "--repo", str(repo.path),
                  "--apply")  # fmt: skip
    assert out["remove"] == [] and [row["path"] for row in out["refused"]] == [".mcp.json"]
    assert (root / ".mcp.json").exists()


def test_folds_case_matches_the_file_system(tmp_path):
    (tmp_path / "Probe").mkdir()
    assert _rewind_paths.folds_case(tmp_path) == (tmp_path / "pROBE").exists()
