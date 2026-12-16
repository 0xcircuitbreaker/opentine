"""Typed "does not exist" exceptions the CLI maps to its error codes (0.99.12).

Each subclasses the builtin it replaces, so every existing ``except KeyError``
or ``except FileNotFoundError`` still catches it; ``commands.errors.classify``
turns them into exit 3 ``not_found`` or the ``no_repository`` code.
"""

from __future__ import annotations


class NotFound(KeyError):
    """A run, ref, step or object that does not exist; ``reason`` names which."""

    reason = "object"

    def __str__(self) -> str:  # the message, not KeyError's quoted repr
        return str(self.args[0]) if self.args else ""


class RefNotFound(NotFound):
    reason = "ref"


class RunNotFound(NotFound):
    reason = "run"


class NoRepository(FileNotFoundError):
    """No ``.tine`` repository where one was needed."""


__all__ = ["NoRepository", "NotFound", "RefNotFound", "RunNotFound"]
