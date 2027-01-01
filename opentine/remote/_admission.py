"""Default admission policy, and how a ref move is admitted: decide, commit, then record.

A policy decides a ref move before it happens, but the record of an admitted
move (a VSA, ``_vsa``) is only true once the move has committed. So ``admit``
may return a callable that writes its record; :func:`admit_move` collects it and
:func:`settle` calls it after the commit. A move that is refused, conflicts or
fails never gets there, and leaves no record.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterable
from typing import Any

from opentine.remote.interfaces import Identity

#: Writes the record of one admitted ref move; ``None`` when there is none to write.
Receipt = Callable[[], None] | None


class RefRefused(PermissionError):
    """The admission policy refused this ref; the 403 names it."""

    def __init__(self, ref: str):
        super().__init__(f"the trust policy does not admit {ref}")
        self.ref = ref


class AllowAdmission:
    def admit(self, identity: Identity, operation: str, facts: dict[str, Any]) -> Receipt:
        return None


def admit_move(service: Any, identity: Identity, facts: dict[str, Any]) -> Receipt:
    """Decide one ref move; hand the result to :func:`settle` once it has committed."""
    try:
        receipt = service.admission.admit(identity, "update_ref", facts)
    except PermissionError as exc:
        raise RefRefused(str(facts["name"])) from exc
    return receipt if callable(receipt) else None


def settle(receipts: Iterable[Receipt]) -> None:
    """Write the records of committed moves, each on its own.

    The refs have moved, so a failed write cannot refuse the push: it is reported
    on the server's stderr and the move simply has no record. Pushing the same ref
    again is admitted again and writes one.
    """
    for receipt in receipts:
        try:
            if receipt is not None:
                receipt()
        except Exception as exc:  # noqa: BLE001 - any sink may fail; the move stands
            print(f"tine serve: a ref moved but its VSA was not written: {exc}", file=sys.stderr)
