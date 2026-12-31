"""The review runner's configuration is the operator's; a pushed tree supplies none of it."""

from __future__ import annotations

import base64
import json
import shutil
import sys
from pathlib import Path

import pytest

from opentine import _eval_ci, _review_runner
from opentine._eval_ci_source import Source, inside
from opentine._eval_scorers import ScorerError
from tests.test_review_runner import RUNNER, _checkout, _key, _tine, keys  # noqa: F401

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
SCORER = """\
import sys

def score(output, item):
    return "opentine._review_runner" not in sys.modules
"""


def _python_evals(folder: Path, scorer: str = "scorer/s.py") -> None:
    (folder / scorer).parent.mkdir(parents=True, exist_ok=True)
    (folder / scorer).write_text(SCORER, "utf-8")
    text = '[[eval]]\nname = "smoke"\ndataset = "evals/smoke.jsonl"\n'
    text += f'scorer = "python:{scorer}:score"\n'
    where = folder / ".tine" if (folder / ".tine").is_dir() else folder
    (where / "evals.toml").write_text(text, "utf-8")


@pytest.fixture
def push(keys, capsys, monkeypatch):  # noqa: F811
    root, _ = _checkout(keys, "p", monkeypatch)
    public = _key(RUNNER).public_key().public_bytes_raw().hex()
    code, out = _tine(
        capsys,
        "review",
        "create",
        "push",
        "--title",
        "P",
        "--reviewer",
        public,
        "--key-file",
        str(keys / "user.key"),
        "--repo",
        str(root),
        "--json",
    )
    assert code == 0, out

    def run(*extra: str, fleet: Path | None = None) -> tuple[int, dict, str]:
        argv = ["review", "runner", "push", "--fleet",
                str(fleet or keys / "p-fleet" / "fleet.toml"), "--trust",
                "--event", str(keys / "p.event.json"), "--output", str(keys / "p-out"),
                "--key-file", str(keys / "runner.key"), "--repo", str(root), *extra]  # fmt: skip
        from opentine import cli

        try:
            cli.main([*argv, "--json"])
            code = 0
        except SystemExit as exc:
            code = int(exc.code or 0) if not isinstance(exc.code, str) else 1
        text = "".join(capsys.readouterr())
        return code, json.loads(text)["runner"] if code == 0 else {}, text

    return root, keys / "p-operator", run


def _levels(report: dict) -> tuple[str, list[str]]:
    predicate = json.loads(base64.b64decode(report["vsa"]["payload"]))["predicate"]
    return predicate["verificationResult"], sorted(predicate["verifiedLevels"], reverse=True)


def _pushed_config(root: Path) -> None:
    (root / ".tine" / "runner.toml").write_text(
        '[runner]\nevals = ".tine/evals.toml"\n\n[[model]]\nname = "m"\n'
        'endpoint = "https://other.example.invalid/v1"\ncredential_env = "OTHER_KEY"\n',
        "utf-8",
    )


def test_a_runner_config_in_the_pushed_tree_is_refused(push, keys):  # noqa: F811
    root, _, run = push
    _pushed_config(root)
    for extra in ((), ("--config", str(root / ".tine" / "runner.toml"))):
        code, _, text = run(*extra)
        assert code != 0 and "pushed tree" in text and "--trust-tree" in text
    assert not (keys / "p-out" / "vsa.json").exists()


def test_a_link_in_the_pushed_tree_is_not_an_operator_config(push):
    root, operator, _ = push
    link = root / ".tine" / "runner.toml"
    try:
        link.symlink_to(operator / "runner.toml")
    except OSError:
        pytest.skip("symbolic links are not available")
    with pytest.raises(ValueError, match="pushed tree"):
        _review_runner.find_config(root, None)
    assert inside(link, root)


def test_the_operator_config_wins_over_the_pushed_one(push):
    root, operator, run = push
    _pushed_config(root)
    (root / ".tine" / "evals.toml").write_text("not toml", "utf-8")
    code, report, text = run("--config", str(operator / "runner.toml"))
    assert code == 0, text
    assert report["sandbox"]["egress"] == ["models.example.invalid:443"]
    assert set(report["credentials"]) == {"RUNNER_MODEL_KEY"}
    assert _levels(report) == ("PASSED", ["OPENTINE_REVIEWED", "OPENTINE_EVALS_PASSED"])


def test_without_a_config_no_evals_level_is_recorded(push):
    code, report, text = push[2]()
    assert code == 0, text
    assert report["evals"] is None
    assert _levels(report) == ("PASSED", ["OPENTINE_REVIEWED"])


def test_an_operator_config_cannot_name_evals_in_the_pushed_tree(push):
    root, operator, run = push
    (root / ".tine" / "evals.toml").write_text("", "utf-8")
    where = (root / ".tine" / "evals.toml").as_posix()
    (operator / "runner.toml").write_text(f'[runner]\nevals = "{where}"\n', "utf-8")
    code, _, text = run("--config", str(operator / "runner.toml"))
    assert code != 0 and "must not be in the pushed tree" in " ".join(text.split())


def test_a_fleet_manifest_in_the_pushed_tree_needs_trust_tree(push, keys):  # noqa: F811
    root, _, run = push
    pushed = root / "fleet.toml"
    shutil.copy(keys / "p-fleet" / "fleet.toml", pushed)
    code, _, text = run(fleet=pushed)
    assert code != 0 and "outside the pushed tree" in " ".join(text.split())
    code, _, text = run("--trust-tree", fleet=pushed)
    assert code == 0, text


def test_an_operator_python_scorer_runs_outside_the_signing_process(push):
    _, operator, run = push
    _python_evals(operator)
    code, report, text = run("--config", str(operator / "runner.toml"))
    assert code == 0, text
    folder = Path(report["evals"]["evals"][0]["dir"])
    assert report["evals"]["ok"] is True and (folder / "scorer.json").is_file()
    assert not [
        m
        for m in sys.modules.values()
        if str(getattr(m, "__file__", "") or "").startswith(str(operator))
    ]


def test_trust_tree_reads_the_tree_and_still_isolates_its_scorer(push):
    root, operator, run = push
    _pushed_config(root)
    shutil.copytree(operator / "evals", root / "evals")
    _python_evals(root)
    code, report, text = run("--trust-tree")
    assert code == 0, text
    assert (Path(report["evals"]["evals"][0]["dir"]) / "scorer.json").is_file()


def test_a_key_the_scorer_could_read_is_refused(tmp_path):
    _python_evals(tmp_path)
    key = tmp_path / "scorer" / "runner.key"
    key.write_text(RUNNER, "utf-8")
    source = Source(tmp_path, python=True, private=(key,))
    with pytest.raises(ScorerError, match="may read"):
        source.scorer("python:scorer/s.py:score")


def test_a_checkout_python_scorer_is_refused_by_default(tmp_path):
    ran = tmp_path / "ran"
    (tmp_path / "s.py").write_text(f"open({str(ran)!r}, 'w')\n", "utf-8")
    config = tmp_path / "evals.toml"
    config.write_text(
        '[[eval]]\nname = "a"\ndataset = "d"\nscorer = "python:s.py:score"\n', "utf-8"
    )
    with pytest.raises(ScorerError, match="--trust-tree"):
        _eval_ci.run_ci(config, None, tmp_path / "out", repo_path=tmp_path)
    assert not ran.exists()
