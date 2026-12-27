"""0.99.12 (CLI-6, RSI-6, CLI-1): typed error codes and errors off stdout.

* every ``--json`` failure carries a stable ``error.code`` an agent can branch
  on (``not_found`` exit 3, ``no_repository``, ``usage``, ``refused``,
  ``verification_failed``) and, where it narrows things, a ``reason`` slug;
* under ``--json`` the error is JSON on stdout and nothing goes to stderr;
* without ``--json`` an error never lands on stdout;
* no command prints a ``[red]`` error on the stdout console (a ratchet).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from opentine import cli, schemas
from opentine.commands import errors
from opentine.schemas.defs_cli import ERROR_CODES

PACKAGE = Path(cli.__file__).parent
RED_PRINT = re.compile(r"\bconsole\.print\(\s*f?\"\[red\]")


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
    assert schemas.validate_output(document) == []
    assert schemas.validate(document, "tine-cli-error-1")[1] == []
    return document["error"]


@pytest.fixture
def empty(tmp_path, monkeypatch) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture
def repo(empty, capsys) -> Path:
    assert _invoke(capsys, "init", str(empty))[0] == 0
    return empty


def test_a_missing_run_is_not_found_exit_3_with_json_only(empty, capsys) -> None:
    code, out, err = _invoke(capsys, "show", "nosuch", "--json")
    assert (code, err) == (3, "")
    assert _error(out) == {
        "code": "not_found",
        "exit_code": 3,
        "message": "Run not found: nosuch",
        "reason": "run",
    }


def test_a_missing_ref_is_not_found_with_reason_ref(repo, capsys) -> None:
    code, out, err = _invoke(capsys, "repo", "show", "heads/nope", "--json")
    error = _error(out)
    assert (code, err, error["code"], error["reason"]) == (3, "", "not_found", "ref")


def test_no_repository_has_its_own_code(empty, capsys) -> None:
    code, out, err = _invoke(capsys, "log", "--json")
    error = _error(out)
    assert (code, err, error["code"], error["exit_code"]) == (1, "", "no_repository", 1)


def test_a_usage_error_under_json_writes_no_usage_text(empty, capsys) -> None:
    code, out, err = _invoke(capsys, "show", "r", "--json", "--no-such-flag")
    error = _error(out)
    assert (code, err, error["code"]) == (2, "", "usage")


def test_a_refusal_is_refused(empty, capsys) -> None:
    code, out, err = _invoke(capsys, "keygen", "--json")
    error = json.loads(out)["error"]
    assert (code, err, error["code"], error["exit_code"]) == (1, "", "refused", 1)


def test_verification_failed_keeps_its_code(capsys) -> None:
    previous = errors.set_json_mode(True)
    try:
        with pytest.raises(SystemExit) as exit_:
            errors.fail("digest mismatch", errors.VERIFICATION_FAILED)
    finally:
        errors.set_json_mode(previous)
    out, err = capsys.readouterr()
    assert (exit_.value.code, err) == (4, "")
    assert _error(out)["code"] == "verification_failed"


def test_an_uncaught_typed_not_found_maps_centrally(capsys) -> None:
    from opentine._not_found import RefNotFound
    from opentine.commands.guard import guarded_dispatch

    def boom() -> None:
        raise RefNotFound("no such ref: heads/x")

    with pytest.raises(SystemExit) as exit_:
        guarded_dispatch(boom)
    assert exit_.value.code == 3
    assert "no such ref: heads/x" in capsys.readouterr().err


def test_a_reason_that_is_not_a_slug_is_dropped() -> None:
    body = errors.error_payload("x", errors.NOT_FOUND, reason="Not A Slug")["error"]
    assert "reason" not in body and body["code"] == "not_found"


def test_every_code_is_in_the_published_enum() -> None:
    assert set(ERROR_CODES) == set(errors.KINDS)


@pytest.mark.parametrize(
    "argv",
    [("show", "nosuch"), ("keygen",), ("export", "nosuch"), ("tag", "nosuch")],
    ids=["show", "keygen", "export", "tag"],
)
def test_a_failing_command_leaves_stdout_empty(empty, capsys, argv) -> None:
    code, out, err = _invoke(capsys, *argv)
    assert code != 0 and out == "" and err.strip()


@pytest.mark.parametrize("argv", [("show", "nosuch"), ("export", "nosuch")])
def test_a_missing_run_exits_3_without_json(empty, capsys, argv) -> None:
    code, out, err = _invoke(capsys, *argv)
    assert (code, out) == (3, "") and "Run not found: nosuch" in err


def test_no_red_error_is_printed_on_the_stdout_console() -> None:
    offenders = [
        f"{path.relative_to(PACKAGE)}:{text.count(chr(10), 0, match.start()) + 1}"
        for path in sorted(PACKAGE.rglob("*.py"))
        for text in [path.read_text(encoding="utf-8")]
        for match in RED_PRINT.finditer(text)  # the call may wrap onto the next line
    ]
    assert offenders == []
