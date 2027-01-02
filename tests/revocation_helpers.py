"""Revoke a pinned key in tests, by either route: the owner's trust bundle or this machine."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from opentine import _trust_bundle
from opentine._key_lifecycle import update_registry
from tests.key_roles_helpers import OWNER, OWNER_NAME

ROUTES = ("bundle", "local")
SINCE = "2026-06-01T00:00:00Z"


def payload(store: Path) -> dict[str, Any]:
    return json.loads((Path(store) / "trust-bundle.note").read_text("utf-8").split("\n")[1])


def revoke(route: str, store: Path, *keys: str) -> None:
    """Revoke *keys*; the next bundle names them for the same roles as before."""
    if route == "local":
        for key in keys:
            update_registry(key, revoked_at=SINCE)
        return
    held = payload(store)
    table = {**held["trust_policy"].get("key_lifecycle", {}),
             **{key: {"revoked_at": SINCE} for key in keys}}  # fmt: skip
    held |= {"serial": held["serial"] + 1,
             "trust_policy": {**held["trust_policy"], "key_lifecycle": table}}  # fmt: skip
    (Path(store) / "trust-bundle.note").write_bytes(_trust_bundle.sign(held, OWNER, OWNER_NAME))


def add_keys(store: Path, **roles: str) -> None:
    """Name one more key for each role in the next bundle."""
    held = payload(store)
    table = dict(held["key_roles"]["roles"])
    for role, key in roles.items():
        table[role] = sorted({*table.get(role, []), key})
    held |= {"serial": held["serial"] + 1, "key_roles": {"version": 1, "roles": table}}
    (Path(store) / "trust-bundle.note").write_bytes(_trust_bundle.sign(held, OWNER, OWNER_NAME))


__all__ = ["ROUTES", "SINCE", "add_keys", "payload", "revoke"]
