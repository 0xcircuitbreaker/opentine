"""Type names shared by the repository modules."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ForwardRef, Protocol, TypeAlias

# Internal annotations only. At run time these are references, so importing them imports
# nothing, and ``typing.get_type_hints`` does not fail on them. It may return the
# reference, not the class: a public method names its types through ``opentine._hints``.
if TYPE_CHECKING:
    from opentine.repository._gc import GcResult as GcResult
    from opentine.repository.store import Repo as Repo

    _Repo: TypeAlias = Repo
else:
    GcResult = ForwardRef("GcResult", module="opentine.repository._gc")
    # ``_Repo`` is for a public module, whose ``import *`` must not bring in a reference.
    Repo = _Repo = ForwardRef("Repo", module="opentine.repository.store")

#: A JSON object, such as a decoded payload or ``config.json``.
Json: TypeAlias = dict[str, Any]
#: Rows of strings, such as those of a holds file.
Rows: TypeAlias = list[dict[str, str]]


class ObjectReader(Protocol):
    """What a pack walk or a validator needs: a ``Repo``, or a view staged over one."""

    def has(self, oid: str) -> bool: ...

    def raw(self, oid: str) -> bytes: ...
