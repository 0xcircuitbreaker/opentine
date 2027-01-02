"""Where key roles get their power (0.59): an owner-signed trust bundle.

``.tine/key-roles.toml`` is a file in the repository, so a loop that can write
the repository can add its own key to ``policy``, ``scorer`` or ``stopper``.
From 0.59 those roles grant powers only when they come from a trust bundle
(SPEC 8.26, :mod:`opentine._trust_bundle`) whose payload carries them as
``"key_roles": {"version": 1, "roles": {...}}`` and whose owner key is pinned
*outside* the repository:

* the owner verifier key (``name+hash+key``): ``$OPENTINE_TRUST_OWNER``, else
  the file ``$XDG_CONFIG_HOME/opentine/trust-owner`` (one line);
* the bundle: ``$OPENTINE_TRUST_BUNDLE``, else ``.tine/trust-bundle.note``
  (in the repository is fine: it is signed);
* rollback: the highest serial accepted per owner is kept in
  ``$XDG_CONFIG_HOME/opentine/trust-bundle-serials.json``; a lower serial is
  refused as in 0.51.

:func:`resolve` answers ``{"roles", "status", "source"}`` where ``status`` is
``pinned`` (roles from a verified bundle), ``unpinned`` (only the unsigned
file, or a bundle with no pinned owner) or ``absent``. A pinned owner with a
bad, stale or rolled-back bundle raises :class:`KeyRoleError`: fail closed.
Unpinned roles may still *refuse* (key separation); they never grant.

A key it names can be revoked: by the bundle (``revoked_at`` in its trust policy's
``key_lifecycle``) or on this machine (``tine key revoke``). Both read the same here.
``roles`` leaves such a key out, except under ``optimizer``, which only restricts.
``listed`` keeps the roles as signed, for a check that restricts or that asks whether a
role is named at all; ``revoked`` says why each key went.

So a reader has two sets. What a record *grants* counts for the keys of
:func:`granting`; what it *blocks* (a delisting, a withdrawal, a crossed threshold)
counts for the keys of :func:`blocking`. A revocation then never undoes a block.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from opentine import _json_shallow, _safe_write
from opentine._key_roles import FILE_NAME, OPTIMIZER, KeyRoleError, load, parse_doc

BUNDLE_NAME = "trust-bundle.note"
OWNER_ENV = "OPENTINE_TRUST_OWNER"
BUNDLE_ENV = "OPENTINE_TRUST_BUNDLE"
UNPINNED = ("key roles are unpinned: no trust bundle signed by an owner key pinned outside "
            "the repository names them (tine trust bundle create --key-roles)")  # fmt: skip


def _config_dir() -> Path:
    from opentine._trust_policy import policy_file

    return policy_file().parent


def owner_vkey() -> str | None:
    """The pinned owner verifier key, or ``None`` when none is pinned."""
    value = os.environ.get(OWNER_ENV, "").strip()
    if not value:
        try:
            value = (_config_dir() / "trust-owner").read_bytes().decode("utf-8").strip()
        except (OSError, UnicodeDecodeError):
            value = ""
    return value or None


def _serials() -> dict[str, int]:
    try:
        data = _json_shallow.loads_file((_config_dir() / "trust-bundle-serials.json").read_bytes())
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if type(v) is int} if isinstance(data, dict) else {}


def _remember(owner: str, serial: int) -> None:
    seen = _serials()
    if seen.get(owner, 0) >= serial:
        return
    seen[owner] = serial
    path = _config_dir() / "trust-bundle-serials.json"
    try:
        _safe_write.make_dir(path.parent)
        _safe_write.write_bytes(path, (json.dumps(seen, sort_keys=True) + "\n").encode("utf-8"))
    except OSError:
        pass  # a read-only config: the floor stays where it was


def bundle_path(store: Path) -> Path:
    named = os.environ.get(BUNDLE_ENV, "").strip()
    return Path(named) if named else Path(store) / BUNDLE_NAME


def _revoked(policy: dict[str, Any]) -> dict[str, str]:
    """``{key: why}`` for the keys a bundle's trust policy revokes, as ``tine verify`` says it."""
    from opentine._key_lifecycle import check_table
    from opentine._key_lifecycle_verify import Windows, refused

    table = check_table(policy.get("key_lifecycle", {}))
    held = Windows((table,))
    return {key: why for key in table if (why := refused(held.judge(key)))}


def _revoked_here(listed: dict[str, list[str]]) -> dict[str, str]:
    """``{key: why}`` for the named keys that this machine's own sources revoke."""
    from opentine._key_lifecycle_verify import refused, windows

    held = windows()
    named = {key for keys in listed.values() for key in keys}
    return {key: why for key in sorted(named) if (why := refused(held.judge(key)))}


def still_named(payload: dict[str, Any]) -> list[str]:
    """A warning per key that a bundle *payload* revokes and still pins or gives a role."""
    policy, roles = payload["trust_policy"], payload.get("key_roles", {}).get("roles", {})
    lists = {"pin": policy.get("pin", []), **{r: k for r, k in roles.items() if r != OPTIMIZER}}
    places = {key: sorted(name for name, keys in lists.items() if key in keys)
              for key in sorted(_revoked(policy))}  # fmt: skip
    return [f"the bundle revokes {key} and still names it ({', '.join(names)}): readers before "
            "0.99.24 still accept it; once it is left out, nothing it signed to block counts"
            for key, names in places.items() if names]  # fmt: skip


def _from_bundle(store: Path, owner: str) -> dict[str, Any]:
    from opentine._trust_bundle import BundleError, open_bundle

    try:
        note = bundle_path(store).read_bytes()
    except FileNotFoundError as exc:
        # A pinned owner and no bundle fails closed: deleting the file is not a downgrade.
        raise KeyRoleError(f"trust bundle missing for the pinned owner: {exc}") from exc
    except OSError as exc:
        raise KeyRoleError(f"trust bundle: {exc}") from exc
    try:
        payload = open_bundle(note, owner, min_serial=_serials().get(owner, 0))
    except BundleError as exc:
        raise KeyRoleError(f"trust bundle: {exc}") from exc
    _remember(owner, payload["serial"])
    if "key_roles" not in payload:
        return {"revoked": _revoked(payload["trust_policy"])}
    listed = parse_doc(payload["key_roles"])
    revoked = {**_revoked_here(listed), **_revoked(payload["trust_policy"])}
    roles = {role: keys if role == OPTIMIZER else [key for key in keys if key not in revoked]
             for role, keys in listed.items()}  # fmt: skip
    return {"roles": roles, "listed": listed, "revoked": revoked, "status": "pinned",
            "source": "trust-bundle"}  # fmt: skip


def resolve(store: Path | None) -> dict[str, Any]:
    """``{"roles", "listed", "revoked", "status", "source"}`` for a ``.tine`` directory."""
    if store is None:
        return _unpinned(None, "absent")
    owner = owner_vkey()
    found = _from_bundle(Path(store), owner) if owner is not None else {}
    if "roles" in found:
        return found
    roles = load(Path(store) / FILE_NAME)
    there = roles is not None or bundle_path(Path(store)).is_file()
    return {**_unpinned(roles, "unpinned" if there else "absent"), **found}


def _unpinned(roles: dict[str, list[str]] | None, status: str) -> dict[str, Any]:
    source = FILE_NAME if roles is not None else None
    return {"roles": roles, "listed": roles, "revoked": {}, "status": status, "source": source}


def pinned(store: Path | None) -> dict[str, list[str]] | None:
    """The roles that may grant powers: only those from a pinned bundle."""
    found = resolve(store)
    return found["roles"] if found["status"] == "pinned" else None


def granting(store: Path | None, role: str) -> tuple[set[str], str]:
    """The pinned keys of a guarded *role*, never an optimizer key, and why another is not one.

    The optimizer is the party a monitor, auditor or curator checks, so a key the
    bundle also names as optimizer grants nothing, even when it is pinned. Nor does one
    that the bundle revokes, or that ``tine key revoke`` withdrew on this machine.
    """
    try:
        found = resolve(store)
    except KeyRoleError as exc:
        return set(), f"key-role policy: {exc}"
    if found["status"] != "pinned":
        return set(), f"the {role} role is unpinned (no owner-signed trust bundle)"
    held = found["listed"] or {}
    named = set(held.get(role, [])) - set(held.get(OPTIMIZER, []))
    gone = {key: why for key in named if (why := found["revoked"].get(key))}
    keys = named - set(gone)
    if named and not keys:
        return keys, f"every pinned {role} key is withdrawn: {gone[min(gone)]}"
    return keys, f"the signer is not a pinned {role} key" if keys else f"no {role} key is pinned"


def blocking(store: Path | None, *roles: str) -> set[str]:
    """The pinned keys of *roles* whose blocks count: a revoked one's too, no optimizer's.

    Empty when the roles are unpinned or unreadable; such a reader grants nothing either.
    """
    try:
        found = resolve(store)
    except KeyRoleError:
        return set()
    held = (found["listed"] or {}) if found["status"] == "pinned" else {}
    return {key for role in roles for key in held.get(role, [])} - set(held.get(OPTIMIZER, []))


__all__ = ["BUNDLE_NAME", "UNPINNED", "blocking", "bundle_path", "granting", "owner_vkey", "pinned",
           "resolve"]  # fmt: skip
