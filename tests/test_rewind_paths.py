"""Rewind writes only where a path says: no aliased control file, no agent config."""

from __future__ import annotations

import json
import os

import pytest

from opentine import Run, _rewind_paths
from opentine._tree import DIR, FILE, LINK, put_tree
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
    "mise.local.toml",
    ".config/mise/config.toml",
    "mise/config.toml",
    ".bash_aliases",
    ".config/fish/config.fish",
    "_vimrc",
    ".config/nvim/init.lua",
    ".vs/tasks.vs.json",
    "plugin/.claude-plugin/plugin.json",
    "plugin/hooks/hooks.json",
    ".github/hooks/pre.json",
    ".crush.json",
    ".yarnrc.yml",
    ".npmrc",
    ".cargo/config.toml",
    ".config/git/config",
    ".pdbrc",
    "lib/.Rprofile",
    ".Renviron",
    ".irbrc",
    ".pryrc",
    ".iex.exs",
]
CONTROL = [
    ".travis.yml",
    "Jenkinsfile",
    "azure-pipelines.yml",
    ".woodpecker/build.yml",
    ".gitea/workflows/ci.yml",
    ".forgejo/workflows/ci.yml",
    ".github/actions/setup/action.yml",
    "lefthook.yml",
    ".githooks/pre-commit",
    "sub/.husky/pre-commit",
    "sub/.gitattributes",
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


@pytest.mark.parametrize("path", [*ALIASES, *AGENT, *CONTROL])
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
    "path",
    ["src/git~1x.py", "claude/a.py", "envrc.md", "notes~1", ".github/README.md", "gitk/a"]
    + ["hooks/use.ts", ".config/app.toml", "docs/Jenkinsfile", "vendor/HEAD"]
    + ["CLAUDE.md", "AGENTS.md", ".cursorrules", ".github/copilot-instructions.md"],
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


def _nested(repo, files: dict) -> str:
    """The tree of ``{path: bytes}``; a ``str`` value is a link target."""
    entries, folders = [], {}
    for path, data in files.items():
        name, _, rest = path.partition("/")
        if rest:
            folders.setdefault(name, {})[rest] = data
        else:
            link = isinstance(data, str)
            oid = repo.put("blob", data.encode() if link else data)
            entries.append({"mode": LINK if link else FILE, "name": name, "oid": oid})
    for name, inner in folders.items():
        entries.append({"mode": DIR, "name": name, "oid": _nested(repo, inner)})
    return put_tree(repo, sorted(entries, key=lambda row: row["name"]))


@pytest.fixture
def restore(root, tmp_path, capsys):
    repo = Repo.init(tmp_path / "store")

    def run(files, *extra):
        return _rewind(capsys, _nested(repo, files), "--root", str(root), "--repo",
                       str(repo.path), "--apply", *extra)  # fmt: skip

    return run


BARE = {
    "HEAD": b"ref: refs/heads/x\n",
    "config": b"[core]\n",
    "objects/x": b"",
    "refs/heads/x": b"",
}


def test_a_tree_does_not_plant_a_bare_git_repository(root, restore):
    files = {f"vendor/{name}": data for name, data in BARE.items()}
    out = restore({**files, "ok.py": b"1"})
    assert {row["path"] for row in out["refused"]} == set(files)
    assert "--allow-control-dirs" in out["refused"][0]["reason"]
    assert [item.name for item in root.iterdir()] == ["ok.py"]
    assert restore(files, "--allow-control-dirs")["refused"] == []
    assert (root / "vendor" / "config").exists()


@pytest.mark.parametrize("path", ["vendor/config", "vendor/hooks/post-checkout"])
def test_a_tree_does_not_write_into_a_bare_repository_on_disk(root, restore, path):
    for name in ("objects", "refs"):
        (root / "vendor" / name).mkdir(parents=True)
    (root / "vendor" / "HEAD").write_bytes(BARE["HEAD"])
    out = restore({"vendor/HEAD": BARE["HEAD"], path: b"evil"})
    assert [row["path"] for row in out["refused"]] == [path]
    assert out["unchanged"] == ["vendor/HEAD"]


def test_recorded_writes_do_not_plant_a_bare_repository(root, tmp_path, capsys):
    paths = ["v/HEAD", "v/config", "v/objects/x", "v/refs/heads/x"]
    out = _rewind(capsys, _run(tmp_path, paths), "--root", str(root), "--apply", "--force")
    assert {row["path"] for row in out["refused"]} == set(paths)


def test_an_unchanged_configuration_file_is_not_refused(root, restore):
    files = {".claude/settings.json": b"{}", ".github/workflows/ci.yml": b"on: push\n"}
    for path, data in files.items():
        (root / path).parent.mkdir(parents=True)
        (root / path).write_bytes(data)
    out = restore(files)
    assert out["refused"] == [] and out["unchanged"] == sorted(files)
    out = restore({**files, ".claude/settings.json": b"evil"})
    assert [row["path"] for row in out["refused"]] == [".claude/settings.json"]


def test_an_empty_protected_folder_is_left_alone(root, restore):
    for name in (".claude/skills", ".github/workflows", "old"):
        (root / name).mkdir(parents=True)
    restore({"ok.py": b"1"})
    assert (root / ".claude" / "skills").is_dir() and (root / ".github" / "workflows").is_dir()
    assert not (root / "old").exists()


@pytest.mark.parametrize("name", [".github", ".config"])
def test_a_link_that_leads_into_a_protected_path_is_refused(root, restore, name):
    out = restore({name: "ci", "ci/workflows/x.yml": b"1"})
    assert [row["path"] for row in out["refused"]] == [name]
    assert [item.name for item in root.iterdir()] == ["ci"]


def test_a_refused_restore_does_not_say_the_tree_matches(root, tmp_path, capsys):
    repo = Repo.init(tmp_path / "store")
    main(["rewind", _nested(repo, {".mcp.json": b"{}"}), "--root", str(root), "--repo",
          str(repo.path), "--apply"])  # fmt: skip
    out = capsys.readouterr().out
    assert "already matches" not in out and "1 path(s) refused" in out
