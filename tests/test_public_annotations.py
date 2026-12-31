"""py.typed promises types: every function behind ``opentine.__all__`` is fully annotated."""

from __future__ import annotations

import inspect
from collections.abc import Iterator

import opentine


def _functions(name: str, value: object) -> Iterator[tuple[str, object]]:
    if not inspect.isclass(value):
        yield name, value
        return
    for attribute in dir(value):
        if attribute.startswith("_") and attribute != "__init__":
            continue
        member = inspect.getattr_static(value, attribute)
        if isinstance(member, (staticmethod, classmethod)):
            member = member.__func__
        elif isinstance(member, property):
            member = member.fget
        yield f"{name}.{attribute}", member


def _missing(label: str, function: object) -> list[str]:
    function = inspect.unwrap(function)
    if not inspect.isfunction(function) or not function.__module__.startswith("opentine"):
        return []
    signature = inspect.signature(function)
    missing = [
        f"{label}({name})"
        for position, (name, parameter) in enumerate(signature.parameters.items())
        if parameter.annotation is parameter.empty
        and not (position == 0 and name in ("self", "cls"))
    ]
    if signature.return_annotation is signature.empty and not label.endswith(".__init__"):
        missing.append(f"{label} -> ?")
    return missing


def test_every_public_function_and_method_is_fully_annotated():
    checked = [
        (label, function)
        for name in opentine.__all__
        for label, function in _functions(name, getattr(opentine, name))
    ]
    assert len(checked) > 100
    assert [gap for label, function in checked for gap in _missing(label, function)] == []
