"""``tine eval ci --config-from REV``: the reviewed commit judges, the checkout is judged."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from opentine import cli

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
ROOT = Path(__file__).resolve().parents[1]
WHEN = "2026-11-01T12:00:00Z"
CONFIG = """\
[[eval]]
name = "exact"
dataset = "evals/d.jsonl"
outputs = "out.jsonl"
scorer = "exact"

[[eval]]
name = "schema"
dataset = "evals/d.jsonl"
outputs = "out.jsonl"
scorer = "json-schema:evals/s.json"

[[eval]]
name = "code"
dataset = "evals/d.jsonl"
outputs = "out.jsonl"
scorer = "python:evals/code/s.py:score"
"""


def _git(root: Path, *argv: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@example.invalid"}  # fmt: skip
    done = subprocess.run(["git", "-C", str(root), *argv], check=True, capture_output=True, env=env)
    return done.stdout.decode().strip()


def _outputs(root: Path, text: str) -> None:
    row = {"id": "q", "input": "1", "output": text, "run": "run:away"}
    (root / "out.jsonl").write_text(json.dumps(row) + "\n", "utf-8")


@pytest.fixture
def checkout(tmp_path, monkeypatch) -> tuple[Path, str]:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    (tmp_path / "k.key").write_text("5a" * 32, "utf-8")
    root = tmp_path / "work"
    (root / "evals" / "code").mkdir(parents=True)
    (root / ".tine").mkdir()
    (root / ".tine" / "evals.toml").write_text(CONFIG, "utf-8")
    item = {"id": "q", "input": "1", "expected": "good"}
    (root / "evals" / "d.jsonl").write_text(json.dumps(item) + "\n", "utf-8")
    (root / "evals" / "s.json").write_text('{"enum": ["good"]}', "utf-8")
    (root / "evals" / "code" / "helper.py").write_text("WANT = 'good'\n", "utf-8")
    (root / "evals" / "code" / "s.py").write_text(
        "from helper import WANT\n\ndef score(output, item):\n    return output == WANT\n", "utf-8"
    )
    _outputs(root, "good")
    _git(root, "init", "-q")
    _git(root, "add", "-A", "-f")
    _git(root, "commit", "-q", "-m", "reviewed")
    return root, _git(root, "rev-parse", "HEAD")


def _ci(capsys, root: Path, *extra: str) -> tuple[int, dict, str]:
    capsys.readouterr()
    code = 0
    try:
        cli.main(["eval", "ci", "--key-file", str(root.parent / "k.key"), "--repo", str(root),
                  "--output", str(root.parent / "out"), "--created-at", WHEN, "--json",
                  *extra])  # fmt: skip
    except SystemExit as exc:
        code = int(exc.code or 0) if not isinstance(exc.code, str) else 1
    out, err = capsys.readouterr()
    return code, json.loads(out) if out.startswith("{") else {}, " ".join((out + err).split())


def _loosen(root: Path) -> None:
    """The change edits every file that judges it, and its output is wrong."""
    _outputs(root, "bad")
    (root / ".tine" / "evals.toml").write_text(
        CONFIG.replace('scorer = "exact"', 'scorer = "exact"\nmin_pass_rate = 0'), "utf-8"
    )
    item = {"id": "q", "input": "1", "expected": "bad"}
    (root / "evals" / "d.jsonl").write_text(json.dumps(item) + "\n", "utf-8")
    (root / "evals" / "s.json").write_text("{}", "utf-8")
    (root / "evals" / "code" / "helper.py").write_text("WANT = 'bad'\n", "utf-8")


def test_the_reviewed_commit_judges_the_checkouts_outputs(checkout, capsys):
    root, rev = checkout
    code, row, text = _ci(capsys, root, "--config-from", rev)
    assert code == 0 and [e["ok"] for e in row["evals"]] == [True] * 3, text
    assert row["config"] == f"{rev}:.tine/evals.toml"
    _loosen(root)
    code, row, text = _ci(capsys, root, "--config-from", rev)
    assert code == 1 and [e["ok"] for e in row["evals"]] == [False] * 3, text


def test_a_missing_file_or_commit_is_a_plain_refusal(checkout, capsys):
    root, rev = checkout
    code, _, text = _ci(capsys, root, "--config-from", rev, "--config", "nowhere.toml")
    assert code == 1 and "--config-from" in text and "Traceback" not in text
    code, _, text = _ci(capsys, root, "--config-from", "f" * 40)
    assert code == 1 and "--config-from" in text
    code, _, text = _ci(capsys, root, "--config-from", rev, "--config", "../evals.toml")
    assert code == 1 and "relative path" in text


def test_checkout_scorers_need_trust_tree_and_stay_isolated(checkout, capsys):
    root, _ = checkout
    code, _, text = _ci(capsys, root)
    assert code == 1 and "--trust-tree" in text
    code, row, text = _ci(capsys, root, "--trust-tree")
    assert code == 0, text
    assert (Path(row["evals"][2]["dir"]) / "scorer.json").is_file()


@pytest.mark.skipif(os.name == "nt" or shutil.which("bash") is None, reason="a shell step")
def test_the_gate_step_reads_the_evals_from_the_base(checkout, tmp_path):
    yaml = pytest.importorskip("yaml")
    root, rev = checkout
    _loosen(root)
    action = yaml.safe_load((ROOT / "actions/gate/action.yml").read_text("utf-8"))
    step = action["runs"]["steps"][1]
    bin_dir = tmp_path / "opentine-venv" / "bin"
    bin_dir.mkdir(parents=True)
    call = "import sys; from opentine.cli import main; sys.exit(main())"
    for name, more in (("python", ""), ("tine", f"-I -c '{call}' ")):
        (bin_dir / name).write_text(f'#!/bin/sh\nexec "{sys.executable}" {more}"$@"\n', "utf-8")
        (bin_dir / name).chmod(0o755)
    env = {**os.environ, **dict.fromkeys(step["env"], ""), "RUNNER_TEMP": str(tmp_path),
           "GITHUB_OUTPUT": str(tmp_path / "output"), "OUT": str(tmp_path / "gate"),
           "EVALS_CONFIG": ".tine/evals.toml",
           "EVAL_KEY_FILE": str(tmp_path / "k.key")}  # fmt: skip

    def gate(ref: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([shutil.which("bash"), "-c", step["run"]], cwd=root,
                              env={**env, "EVALS_REF": ref}, capture_output=True,
                              text=True, timeout=300)  # fmt: skip

    for ref in ("", "0" * 40):
        assert gate(ref).returncode == 2 and not (tmp_path / "output").exists()
    done = gate(rev)
    rows = json.loads((tmp_path / "gate" / "evals.json").read_text("utf-8"))["evals"]
    assert [e["ok"] for e in rows] == [False] * 3, done.stderr
    assert "evals_ok=false" in (tmp_path / "output").read_text("utf-8")
