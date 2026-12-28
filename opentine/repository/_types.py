"""Type names shared by the repository modules."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Protocol, TypeAlias

if TYPE_CHECKING:
    from opentine import repository
    from opentine.repository import _gc, store

# String aliases, for annotations: naming them here imports none of the modules.
GcResult: TypeAlias = "_gc.GcResult"
Repo: TypeAlias = "store.Repo"
#: The class callers hold (``opentine.Repo``), with the run and transfer methods.
PublicRepo: TypeAlias = "repository.Repo"

#: A JSON object, such as a decoded payload or ``config.json``.
Json: TypeAlias = dict[str, Any]
#: Rows of strings, such as those of a holds file.
Rows: TypeAlias = list[dict[str, str]]


class ObjectReader(Protocol):
    """What a pack walk or a validator needs: a ``Repo``, or a view staged over one."""

    def has(self, oid: str) -> bool: ...

    def raw(self, oid: str) -> bytes: ...
