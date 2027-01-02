"""How much of the shared admin state file one user's tenants may fill.

Every tenant's name, members, settings, retention and invitations are in one file, so the
tenants a user created share :data:`MAX_BYTES`. Only a change that makes them larger is
refused: state past the limit from an older server loads, and can be made smaller. Another
role for a member and the archived flag are never refused: they add a byte or two at most.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from opentine.remote._admin_logins import Conflict

MAX_BYTES = 2 * 1024 * 1024


def created(row: dict[str, Any], subject: str) -> bool:
    """Whether *subject* made the tenant; rows of older servers do not say, so their only admin."""
    return _creator(row) == subject


def _creator(row: dict[str, Any]) -> str | None:
    if "created_by" in row:
        return row["created_by"]
    admins = [who for who, role in row["members"].items() if role == "admin"]
    return admins[0] if len(admins) == 1 else None


def _bytes(state: dict[str, Any], names: set[str]) -> int:
    tenants = {name: state["tenants"][name] for name in names if name in state["tenants"]}
    invites = {key: row for key, row in state["invitations"].items() if row["tenant"] in names}
    return len(json.dumps([tenants, invites]))


@contextmanager
def within(
    state: dict[str, Any], name: str, creator: str | None = None, *, fixed: bool = False
) -> Iterator[None]:
    """Refuse the change made inside when it takes tenant *name*'s creator past the limit.

    A *fixed* change only swaps one short value for another, so nothing can pile up.
    """
    if fixed:
        yield
        return
    row = state["tenants"].get(name)
    creator = _creator(row) if row else creator
    names = {name}
    if creator is not None:
        names |= {key for key, held in state["tenants"].items() if created(held, creator)}
    before = _bytes(state, names)
    yield
    if before < _bytes(state, names) > MAX_BYTES:
        raise Conflict("the tenants of this creator hold too much data", "state.limit")


__all__ = ["MAX_BYTES", "created", "within"]
