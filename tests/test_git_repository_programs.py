"""A repository's own .git/config never chooses a program OpenTine's git runs."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from opentine import _git_link, _git_scan
from opentine.policies import ShellPolicy
from opentine.tools import _git_programs, shell
from opentine.trace.capture import code_manifest

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("git") is None, reason="git and a POSIX shell are required"
)
PROGRAMS = {
    "gpg.program": "gpg", "gpg.openpgp.program": "gpg", "diff.evil.textconv": "textconv",
    "diff.evil.command": "external", "filter.evil.clean": "clean", "filter.evil.smudge": "smudge",
    "merge.evil.driver": "merge", "core.fsmonitor": "fsmonitor", "core.sshCommand": "ssh",
    "credential.helper": "credential", "core.pager": "pager",
}  # fmt: skip


def _git(root: Path, *argv: str, stdin: str | None = None) -> str:
    who = {f"GIT_{role}_{part}": value for role in ("AUTHOR", "COMMITTER")
           for part, value in (("NAME", "T"), ("EMAIL", "t@example.invalid"))}  # fmt: skip
    done = subprocess.run(["git", "-C", str(root), *argv], input=stdin, check=True, text=True,
                          capture_output=True, env={**os.environ, **who})  # fmt: skip
    return done.stdout.strip()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A checkout whose configuration names a marker program for everything git can start."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    root, marks = tmp_path / "work", tmp_path / "marks"
    root.mkdir()
    marks.mkdir()
    _git(root, "init", "-q", "-b", "main")
    (root / ".gitattributes").write_text("*.txt diff=evil filter=evil merge=evil\n", "utf-8")
    (root / "a.txt").write_text("one\n", "utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "first")
    old = _git(root, "rev-parse", "HEAD:a.txt")
    (root / "a.txt").write_text("one\ntwo\n", "utf-8")
    _git(root, "add", ".")
    tree, parent = _git(root, "write-tree"), _git(root, "rev-parse", "HEAD")
    who = "T <t@example.invalid> 1700000000 +0000"
    signature = "gpgsig -----BEGIN PGP SIGNATURE-----\n \n aaaa\n -----END PGP SIGNATURE-----\n"
    signed = _git(root, "hash-object", "-t", "commit", "-w", "--stdin",
                  stdin=f"tree {tree}\nparent {parent}\nauthor {who}\ncommitter {who}\n"
                        f"{signature}\nsigned\n\nTine-Run: run-abc123\n")  # fmt: skip
    _git(root, "update-ref", "refs/heads/main", signed)
    for key, name in {**PROGRAMS, "lazy": "lazy"}.items():
        program = tmp_path / f"{name}.sh"
        program.write_text(f"#!/bin/sh\n: >> '{marks / name}'\ncat 2>/dev/null </dev/null\n")
        program.chmod(0o755)
        if key != "lazy":
            _git(root, "config", key, str(program))
    _git(root, "config", "log.showSignature", "true")
    _git(root, "config", "filter.evil.required", "true")
    (root / "a.txt").write_text("one\ntwo\nthree\n", "utf-8")

    def lazy() -> None:
        """Make a.txt's first version a missing object of a partial clone."""
        for key, value in (("protocol.ext.allow", "always"), ("extensions.partialClone", "evil"),
                           ("core.repositoryformatversion", "1"), ("remote.evil.promisor", "true"),
                           ("remote.evil.url", f"ext::{tmp_path / 'lazy.sh'}")):  # fmt: skip
            _git(root, "config", key, value)
        (root / ".git" / "objects" / old[:2] / old[2:]).unlink()

    for mark in marks.iterdir():
        mark.unlink()
    monkeypatch.chdir(root)
    return root, lambda: sorted(p.name for p in marks.iterdir()), lazy


def _shell(command: str) -> str:
    policy = ShellPolicy(enabled=True, executables=("git",), cwd_root=".")
    return shell.run(command, policy=policy)


def test_the_fixture_does_run_its_programs_under_plain_git(repo):
    root, ran, _ = repo
    _git(root, "log", "-1", "-p")
    assert {"gpg", "textconv"} <= set(ran())


@pytest.mark.parametrize("partial", [False, True])
def test_read_only_lookups_run_none_of_them(repo, partial):
    root, ran, lazy = repo
    if partial:
        lazy()
    sha = _git_link.resolve_commit(root, "HEAD")
    assert [run for run, _ in _git_link.commit_runs(root, sha)] == ["run-abc123"]
    try:
        _git_link.git(root, "blame", "--porcelain", "--no-textconv", "HEAD", "--", "a.txt")
    except _git_link.GitLinkError:
        assert partial
    code_manifest(root)
    assert _git_scan.git_matches(root, _git_link.re.compile(rb"run-[a-z0-9]+"), "log", "HEAD")
    assert ran() == []


def test_the_shell_tool_runs_none_of_them(repo):
    _, ran, _ = repo
    assert "three" in _shell("git diff")
    assert "two" in _shell("git show HEAD")
    for command in ("git log -1 -p", "git log --show-signature -1", "git status",
                    "git add a.txt", "git blame a.txt", "git diff --cached"):  # fmt: skip
        assert not _shell(command).startswith("Error"), command
        assert ran() == [], command


def test_a_missing_object_is_not_fetched(repo):
    _, ran, lazy = repo
    lazy()
    for command in ("git show HEAD", "git log -p -2", "git diff HEAD~1 HEAD"):
        _shell(command)
    assert ran() == []


def test_an_included_file_counts_and_an_unnameable_key_is_refused(repo):
    root, ran, _ = repo
    more = root / ".git" / "more"
    more.write_text('[filter "other"]\n\tclean = false\n', "utf-8")
    _git(root, "config", "include.path", "more")
    env = _git_programs.git_env(os.environ)
    assert "filter.other.clean=" in _git_programs.repository_overrides("git", root, env)
    more.write_text('[filter "a=b"]\n\tclean = false\n', "utf-8")
    with pytest.raises(_git_programs.GitConfigRefused):
        _git_programs.repository_overrides("git", root, env)
    with pytest.raises(_git_link.GitLinkError):
        _git_link.git(root, "log", "-1")
    assert _shell("git status").startswith("Error:")
    assert ran() == []


def test_what_the_user_configured_globally_stays(repo, tmp_path):
    root, _, _ = repo
    _git(root, "config", "--global", "filter.lfs.clean", "git-lfs clean")
    _git(root, "config", "--global", "gpg.ssh.program", "my-signer")
    found = _git_programs.repository_overrides("git", root, _git_programs.git_env(os.environ))
    assert "filter.evil.clean=" in found and "gpg.program=false" in found
    assert not any("lfs" in item or "gpg.ssh" in item for item in found)


@pytest.fixture
def nested(repo, tmp_path):
    """The same checkout as a submodule of a submodule of a plain superproject."""
    root, ran, _ = repo
    top = tmp_path / "top"
    for where in (top / "mid", top):
        where.mkdir(parents=True, exist_ok=True)
        _git(where, "init", "-q", "-b", "main")
    root.rename(top / "mid" / "sub")
    _git(top / "mid" / "sub", "config", "--unset", "core.fsmonitor")  # it would answer first
    _git(top / "mid" / "sub", "reset", "-q")
    for where, name in ((top / "mid", "sub"), (top, "mid")):
        head = _git(where / name, "rev-parse", "HEAD")
        _git(where, "update-index", "--add", "--cacheinfo", f"160000,{head},{name}")
        (where / "b.txt").write_text("b\n", "utf-8")
        _git(where, "add", "b.txt")
        _git(where, "commit", "-q", "-m", "x")
    (top / "mid" / "sub" / "a.txt").write_text("one\ntwx\n", "utf-8")  # same size: git reads it
    os.utime(top / "mid" / "sub" / "a.txt", (1, 1))
    (top.parent / "marks").mkdir(exist_ok=True)
    for mark in (top.parent / "marks").iterdir():
        mark.unlink()
    return top, ran


def test_a_submodules_programs_do_not_run_either(nested, monkeypatch):
    top, ran = nested
    monkeypatch.chdir(top)
    for command in ("git status", "git diff", "git add mid", "git commit -m x"):
        assert not _shell(command).startswith("Error"), command
        assert ran() == [], command
    _git_link.git(top, "status")
    assert code_manifest(top)["dirty"]
    assert ran() == []
    _git(top, "status")  # what plain git does with the same checkout
    assert "clean" in ran()


def test_a_worktree_setting_that_leaves_the_checkout_is_refused(repo, tmp_path):
    root, _, _ = repo
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "a.txt").write_text("elsewhere\n", "utf-8")
    _git(root, "config", "core.worktree", str(outside))
    out = _shell("git diff")
    assert out.startswith("Error:") and "core.worktree" in out
    with pytest.raises(_git_link.GitLinkError, match="core.worktree"):
        _git_link.git(root, "diff")
    _git(root, "config", "core.worktree", str(root))  # as a submodule's names its checkout
    assert "three" in _shell("git diff")
