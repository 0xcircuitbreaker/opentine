"""0.99.12: the not-found, usage and corrupt cases the first typing pass missed.

* a missing ref reached through ``repo log`` / ``log`` is ``not_found`` (exit 3,
  reason ``ref``), the same answer ``repo show`` gives;
* ``log`` on the unborn default branch of a fresh repository is an empty log;
* a ref name that can never be valid is ``usage`` (exit 2), not ``error``;
* a refused flag combination is ``usage`` (exit 2), like argparse misuse;
* an artifact that will not parse carries reason ``corrupt``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opentine import cli, schemas


def _invoke(capsys, *argv: str) -> tuple[int, str, str]:
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _error(out: str) -> dict:
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 1, out
    document = json.loads(lines[0])
    assert schemas.validate(document, "tine-cli-error-1")[1] == []
    return document["error"]


@pytest.fixture
def repo(tmp_path, monkeypatch, capsys) -> Path:
    monkeypatch.chdir(tmp_path)
    assert _invoke(capsys, "init", str(tmp_path))[0] == 0
    return tmp_path


@pytest.mark.parametrize(
    "argv",
    [("repo", "log", "heads/nosuch"), ("log", "heads/nosuch"), ("log", "--oneline", "heads/x")],
)
def test_a_missing_ref_in_a_log_is_not_found(repo, capsys, argv) -> None:
    code, out, err = _invoke(capsys, *argv, "--json")
    assert (code, err) == (3, "")
    error = _error(out)
    assert (error["code"], error["reason"]) == ("not_found", "ref")
    assert "no such ref" in error["message"]


def test_log_on_a_fresh_repository_is_empty(repo, capsys) -> None:
    code, out, err = _invoke(capsys, "log", "--json")
    assert (code, err) == (0, "")
    document = json.loads(out)
    assert (document["count"], document["entries"]) == (0, [])
    assert _invoke(capsys, "log")[0] == 0
    code, out, _ = _invoke(capsys, "log", "--oneline", "--json")
    assert (code, json.loads(out)["runs"]) == (0, [])


@pytest.mark.parametrize(
    "argv",
    [
        ("repo", "show", "nosuch"),
        ("repo", "reflog", "nosuch"),
        ("tag", "x", "nosuch"),
        ("repo", "show", "0" * 64),
    ],
)
def test_an_invalid_ref_name_is_usage(repo, capsys, argv) -> None:
    code, out, err = _invoke(capsys, *argv, "--json")
    assert (code, err) == (2, "")
    error = _error(out)
    assert (error["code"], error["reason"]) == ("usage", "ref")


@pytest.mark.parametrize("argv", [("replay", "nosuch"), ("run", "s.py")])
def test_a_refused_flag_combination_is_usage(repo, capsys, argv) -> None:
    code, out, err = _invoke(capsys, *argv, "--json")
    assert (code, err) == (2, "")
    assert _error(out)["code"] == "usage"


def test_a_corrupt_artifact_says_so(repo, capsys) -> None:
    (repo / "bad.tine").write_text("garbage")
    code, out, err = _invoke(capsys, "show", "bad.tine", "--json")
    assert (code, err) == (1, "")
    error = _error(out)
    assert (error["code"], error["reason"]) == ("error", "corrupt")


def test_a_flag_conflict_raised_below_the_cli_is_usage() -> None:
    from opentine._usage_error import UsageError
    from opentine.commands import errors

    assert errors.classify(UsageError("--a and --b cannot be combined")) == (2, None, None)
    invalid = ValueError("invalid ref name: 'nosuch'")
    assert errors.classify(invalid) == (2, None, "ref")
    assert errors.classify(ValueError("something else")) == (1, None, None)


def test_keygen_flag_conflicts_are_usage_not_refused(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    code, out, err = _invoke(capsys, "keygen", "--stdout", "--out", "k.key", "--json")
    assert (code, err) == (2, "")
    assert _error(out)["code"] == "usage"
