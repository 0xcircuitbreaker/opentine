"""``import opentine`` and ``tine --version`` load a handful of modules, not the package.

The bound is a count of modules, never a time. Each case runs in its own interpreter.
"""

from __future__ import annotations

import inspect
import io
import subprocess
import sys
import typing

import pytest
from rich.console import Console

import opentine
from opentine import cli
from opentine._version import __version__

#: Every process needs these: the package, the FIPS shim, the loggers and the version.
CORE = {"opentine", "opentine._fips_shim", "opentine._trace", "opentine._version"}
REPORT = (
    "\nimport sys; print(*(m for m in sys.modules if m.partition('.')[0] in"
    " ('opentine', 'cryptography', 'httpx', 'rich', 'pydantic')))"
)


def _loaded(code: str) -> set[str]:
    done = subprocess.run(
        [sys.executable, "-c", code + REPORT], capture_output=True, text=True, check=True
    )
    return set(done.stdout.splitlines()[-1].split())


@pytest.mark.parametrize(
    ("code", "extra"),
    [
        ("import opentine", set()),
        ("from opentine import __version__", set()),
        ("import opentine.cli", {"opentine.cli"}),
        (
            "from opentine.cli import main\ntry: main(['--version'])\nexcept SystemExit: pass",
            {"opentine.cli"},
        ),
    ],
)
def test_only_the_core_modules_are_loaded(code, extra):
    assert _loaded(code) == CORE | extra


def test_a_run_does_not_load_the_repository_or_the_cli():
    loaded = _loaded("from opentine import Run")
    assert "opentine.graph" in loaded and len(loaded) < 150
    assert not {"opentine.repository", "opentine.runtime", "opentine.cli", "httpx"} & loaded


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_the_short_version_path_prints_what_the_parser_prints(capsys, monkeypatch, flag):
    monkeypatch.setenv("COLUMNS", "10")  # the real parser never wraps it
    said = []
    for run in (cli.main, cli._build_parser().parse_args):
        with pytest.raises(SystemExit) as stopped:
            run([flag])
        said.append((stopped.value.code, capsys.readouterr()))
    assert said[0] == said[1] == (0, (f"opentine {__version__}\n", ""))


def test_every_public_name_resolves_and_is_listed():
    lazy = set(opentine._HOME)
    assert lazy | {"__version__"} == set(opentine.__all__)
    assert set(opentine.__all__) <= set(dir(opentine))
    for name in opentine.__all__:
        assert getattr(opentine, name) is not None
    for name in opentine._SUBMODULES:
        assert getattr(opentine, name).__name__ == f"opentine.{name}"


@pytest.mark.parametrize("module", [opentine, cli])
def test_an_unknown_name_is_an_attribute_error(module):
    with pytest.raises(AttributeError, match="no_such_name"):
        module.no_such_name  # noqa: B018
    assert not hasattr(module, "__no_such_dunder__")


#: The public submodules 0.99.19 loaded with ``import opentine``, below the top level.
NESTED = {
    "billing": "catalog engine service types",
    "redact": (
        "b64 checks edits extra fields flags forms json_parse json_scan memo names obfuscated "
        "padding pem ppk shapes strings_scan survive tails"
    ),
    "repository": "ops pack store verify",
    "trace": "capture exporters importers recorder schema",
}


@pytest.mark.parametrize("package", NESTED)
def test_nested_submodules_are_reachable_after_a_plain_import(package):
    code = (
        "import sys, opentine\n"
        "for name in sys.argv[2:]:\n"
        "    child = getattr(getattr(opentine, sys.argv[1]), name)\n"
        "    assert child.__name__ == f'opentine.{sys.argv[1]}.{name}'\n"
    )
    names = NESTED[package].split()
    done = subprocess.run([sys.executable, "-c", code, package, *names], capture_output=True)
    assert done.returncode == 0, done.stderr.decode()


def _functions():
    for name in opentine.__all__:
        value = getattr(opentine, name)
        if inspect.isfunction(value):
            yield name, value
        elif inspect.isclass(value):
            yield name, value
            for attribute in dir(value):
                member = inspect.getattr_static(value, attribute)
                member = member.fget if isinstance(member, property) else member
                member = getattr(member, "__func__", member)
                ours = (getattr(member, "__module__", None) or "").startswith("opentine")
                if inspect.isfunction(member) and ours:
                    yield f"{name}.{attribute}", member


def test_the_annotations_of_every_public_name_resolve_at_run_time():
    broken = {}
    for name, function in _functions():
        try:
            hints = typing.get_type_hints(function)
        except NameError as exc:
            broken[name] = str(exc)
        else:
            if "ForwardRef" in repr(hints):  # no error, but no type either
                broken[name] = repr(hints)
    assert broken == {}


def test_tool_schema_sees_the_types_of_repository_methods():
    def kind(method, parameter):
        return opentine.tool_schema(method)["input_schema"]["properties"][parameter]["type"]

    assert kind(opentine.Repo.log, "limit") == "integer"
    assert kind(opentine.Repo.fsck, "deep") == "boolean"


def test_a_console_or_command_replaced_on_the_cli_module_is_used(monkeypatch, capsys):
    said, ran = io.StringIO(), []
    monkeypatch.setattr(cli, "console", Console(file=said), raising=False)
    cli.main(["pricing", "list"])
    assert said.getvalue() and not capsys.readouterr().out
    commands = {**cli.FILE_COMMANDS, "ls": lambda args: ran.append(args.command)}
    monkeypatch.setattr(cli, "FILE_COMMANDS", commands, raising=False)
    cli.main(["ls"])
    assert ran == ["ls"]
