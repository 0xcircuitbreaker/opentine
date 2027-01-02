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

The bundle can also revoke a key (``revoked_at`` in its trust policy's ``key_lifecycle``).
The roles here do not look at that: to end a key's power, take it out of its roles.
:func:`revocations` is for the two callers that do, ``tine promote --evals`` (evals,
approvals) and the merge gates. Both only ask whether a signature admits something now, so a new
signature by another key always gets past a refusal.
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


def _payload(store: Path, owner: str) -> dict[str, Any]:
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
    return payload


def _from_bundle(store: Path, owner: str) -> dict[str, list[str]] | None:
    payload = _payload(store, owner)
    return parse_doc(payload["key_roles"]) if "key_roles" in payload else None


def _revoked(policy: dict[str, Any]) -> dict[str, dict[str, str]]:
    from opentine._key_lifecycle import check_table

    table = check_table(policy.get("key_lifecycle", {}))
    return {key: {"revoked_at": entry["revoked_at"]} for key, entry in table.items()
            if "revoked_at" in entry}  # fmt: skip


def revocations(store: Path | None) -> dict[str, dict[str, str]]:
    """``{key: {"revoked_at": TIME}}`` from the pinned owner's bundle, a lifecycle table.

    Empty without a pinned owner. :class:`KeyRoleError` when its bundle does not open.
    """
    owner = owner_vkey()
    if store is None or owner is None:
        return {}
    return _revoked(_payload(Path(store), owner)["trust_policy"])


def still_named(payload: dict[str, Any]) -> list[str]:
    """What to say about each key that a bundle *payload* revokes and still trusts."""
    policy, roles = payload["trust_policy"], payload.get("key_roles", {}).get("roles", {})
    out = []
    for key in sorted(_revoked(policy)):
        held = sorted(r for r, keys in roles.items() if r != OPTIMIZER and key in keys)
        if held:
            out.append(
                f"the bundle revokes {key} and still names it ({', '.join(held)}). Merge gates "
                "and the evals and approvals of tine promote --evals refuse the key; every other "
                "check still accepts it. Take the key out of the roles, and out of the "
                "eval_signers of promotion.toml and of canary policies, to end that. "
                "What it signed to block then stops counting too"
            )
        if key in policy.get("pin", []):
            out.append(f"the bundle revokes {key} and still pins it: TypeScript and browser "
                       "verifiers before 0.99.24 still accept it")  # fmt: skip
    return out


def resolve(store: Path | None) -> dict[str, Any]:
    """``{"roles", "status", "source"}`` for a repository's ``.tine`` directory."""
    if store is None:
        return {"roles": None, "status": "absent", "source": None}
    owner = owner_vkey()
    if owner is not None:
        roles = _from_bundle(Path(store), owner)
        if roles is not None:
            return {"roles": roles, "status": "pinned", "source": "trust-bundle"}
    roles = load(Path(store) / FILE_NAME)
    if roles is not None:
        return {"roles": roles, "status": "unpinned", "source": FILE_NAME}
    there = bundle_path(Path(store)).is_file()
    return {"roles": None, "status": "unpinned" if there else "absent", "source": None}


def pinned(store: Path | None) -> dict[str, list[str]] | None:
    """The roles that may grant powers: only those from a pinned bundle."""
    found = resolve(store)
    return found["roles"] if found["status"] == "pinned" else None


def granting(store: Path | None, role: str) -> tuple[set[str], str]:
    """The pinned keys of a guarded *role*, never an optimizer key, and why another is not one.

    The optimizer is the party a monitor, auditor or curator checks, so a key the
    bundle also names as optimizer grants nothing, even when it is pinned. Nor does one
    that ``tine key revoke`` withdrew on this machine.
    """
    from opentine._key_lifecycle_verify import withdrawn

    try:
        found = resolve(store)
    except KeyRoleError as exc:
        return set(), f"key-role policy: {exc}"
    if found["status"] != "pinned":
        return set(), f"the {role} role is unpinned (no owner-signed trust bundle)"
    held = found["roles"] or {}
    named = set(held.get(role, [])) - set(held.get(OPTIMIZER, []))
    gone = {key: why for key in named if (why := withdrawn(key))}
    keys = named - set(gone)
    if named and not keys:
        return keys, f"every pinned {role} key is withdrawn: {gone[min(gone)]}"
    return keys, f"the signer is not a pinned {role} key" if keys else f"no {role} key is pinned"


__all__ = ["BUNDLE_NAME", "UNPINNED", "bundle_path", "granting", "owner_vkey", "pinned",
           "resolve", "revocations", "still_named"]  # fmt: skip
