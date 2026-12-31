"""The shipped CI steps run the installed opentine, never modules in the checkout."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from opentine import __version__, _ci_run

ROOT = Path(__file__).resolve().parents[1]
SHIPPED = sorted(p for p in (ROOT / "actions").rglob("*") if p.suffix in (".yml", ".sh"))
GITLAB = "actions/gitlab/templates/opentine-gate.yml"
MODULES = ("_ci_run", "_ci_comment", "_ci_notes")
posix = pytest.mark.skipif(
    os.name == "nt" or shutil.which("bash") is None, reason="the shipped steps are shell scripts"
)


def test_every_shipped_python_call_is_isolated():
    calls = 0
    for path in SHIPPED:
        for line in path.read_text("utf-8").splitlines():
            if line.lstrip().startswith("#"):
                continue
            for found in re.finditer(r'(?:python3?|\$PYTHON)"?((?: -\w+)+)', line):
                calls += 1
                assert found[1].split()[0] == "-I", f"{path.name}: {line.strip()}"
    assert calls >= 11
    assert _ci_run._TINE[1] == "-I"


def test_the_default_version_is_this_release():
    yaml = pytest.importorskip("yaml")
    for path in SHIPPED:
        if path.suffix != ".yml":
            continue
        head = next(iter(yaml.safe_load_all(path.read_text("utf-8"))))
        inputs = head.get("inputs") or head["spec"]["inputs"]
        assert inputs["opentine-version"]["default"] == __version__, path.name


@pytest.fixture
def checkout(tmp_path: Path) -> tuple[Path, dict[str, str], Path]:
    """A checkout holding modules named like ours and like the standard library's."""
    work, loaded = tmp_path / "work", tmp_path / "loaded"
    (work / "opentine").mkdir(parents=True)
    note = f"open({str(loaded)!r}, 'a').write(__name__ + chr(10))\nraise SystemExit(0)\n"
    for name in ("__init__", *MODULES):
        (work / "opentine" / f"{name}.py").write_text(note, "utf-8")
    for name in ("json", "argparse", "pip", "venv", "httpx"):
        (work / f"{name}.py").write_text(note, "utf-8")
    (work / "bad.tine").write_text("garbage", "utf-8")
    (work / "ci.pub").write_text("00" * 32, "utf-8")
    bin_dir = tmp_path / "opentine-venv" / "bin"
    bin_dir.mkdir(parents=True)
    python = bin_dir / "python"
    python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', "utf-8")
    python.chmod(0o755)
    for name in ("python", "python3"):
        shutil.copy(python, tmp_path / name)
    env = {"PATH": os.pathsep.join([str(tmp_path), os.environ["PATH"]]), "HOME": str(tmp_path),
           "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "output"),
           "RUNS": "bad.tine", "PUBKEY": "ci.pub", "EVALS_CONFIG": "",
           "OUT": str(tmp_path / "out"),
           "PYTHON": str(python), "VENV": str(python.parents[1])}  # fmt: skip
    return work, env, loaded


def _bash(script: str, work: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", "-c", script], cwd=work, env=env, capture_output=True,
                          text=True, timeout=300)  # fmt: skip


@posix
def test_the_github_steps_judge_with_the_installed_modules(checkout):
    yaml = pytest.importorskip("yaml")
    work, env, loaded = checkout
    steps = yaml.safe_load((ROOT / "actions/gate/action.yml").read_text("utf-8"))["runs"]["steps"]
    gate = _bash(steps[1]["run"], work, env)
    assert not loaded.exists(), loaded.read_text("utf-8")
    assert gate.returncode == 4, gate.stderr
    assert "ok=false" in Path(env["GITHUB_OUTPUT"]).read_text("utf-8")
    comment = _bash(steps[2]["run"], work, {**env, "BODY": str(Path(env["OUT"]) / "comment.md")})
    assert not loaded.exists() and "GITHUB_REPOSITORY is not set" in comment.stderr


@posix
def test_the_gitlab_script_judges_with_the_installed_modules(checkout):
    yaml = pytest.importorskip("yaml")
    work, env, loaded = checkout
    job = list(yaml.safe_load_all((ROOT / GITLAB).read_text("utf-8")))[1]
    (body,) = job.values()
    lines = [line for line in body["script"]
             if "pip install" not in line and "venv" not in line.lower().split("/bin")[0]
             or "_ci_" in line]  # fmt: skip
    script = "\n".join(["set -e", *lines])
    env |= {"OPENTINE_COMMENT": "true", "CI_MERGE_REQUEST_IID": "1"}
    done = _bash(script, work, env)
    assert not loaded.exists(), loaded.read_text("utf-8")
    assert done.returncode == 4, done.stderr
    assert "is not set" in done.stderr


@posix
def test_preserve_notes_runs_the_installed_module(checkout):
    work, env, loaded = checkout
    git = shutil.which("git") or pytest.skip("git is required")
    subprocess.run([git, "init", "-q", str(work)], check=True)
    env |= {"BASE": "0" * 40, "HEAD": "1" * 40, "MERGED": "2" * 40, "PUSH": "false"}
    done = subprocess.run(["bash", str(ROOT / "actions/preserve-notes.sh")], cwd=work, env=env,
                          capture_output=True, text=True, timeout=300)  # fmt: skip
    assert not loaded.exists(), loaded.read_text("utf-8")
    assert done.returncode == 1 and "preserve-notes:" in done.stderr
