"""Which tenant names are already somebody's (0.52 signup, SPEC 8.27).

A tenant exists before it holds data: the operator mints a scoped token for it,
writes a CI trust rule or a quota for it, or an OIDC issuer names it in a claim.
Open signup gives out only names no such source knows (:func:`taken`), and with
an identity provider that can name any tenant (:func:`names_any`), such as OIDC,
it gives out none: there a tenant is registered by an admin bearer token of its own.

A static bearer subject belongs to one tenant, so a subject several tenants'
tokens share (:func:`shared_subject`) holds no role outside the token's tenant.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from opentine.remote.interfaces import Identity


def _leaves(provider: Any) -> Iterator[Any]:
    """The providers behind the wrappers ``reference_app`` puts around the operator's."""
    seen = 0
    while provider is not None and seen < 16:
        inner = getattr(provider, "inner", None) or getattr(provider, "fallback", None)
        if inner is None:
            yield provider
        provider, seen = inner, seen + 1


def _static(provider: Any) -> list[Identity] | None:
    """The identities a provider can ever return, or ``None`` when it cannot say."""
    tokens = getattr(provider, "_tokens", None)
    return list(tokens.values()) if isinstance(tokens, dict) else None


def names_any(provider: Any) -> bool:
    """Whether the server's identity provider may name a tenant not known in advance."""
    return any(_static(leaf) is None for leaf in _leaves(provider))


def shared_subject(provider: Any, identity: Identity | None) -> bool:
    if identity is None:
        return False
    rows = [row for leaf in _leaves(provider) for row in _static(leaf) or ()]
    return identity in rows and any(
        row.subject == identity.subject and row.tenant != identity.tenant for row in rows
    )


def taken(app: Any, name: str) -> bool:
    """Whether data, history or any configured identity source already uses tenant *name*."""
    service = app.service
    if service.index.list_refs(name) or service.objects.list(name, limit=1):
        return True
    rows = [row for leaf in _leaves(service.identities) for row in _static(leaf) or ()]
    if any(row.tenant == name for row in rows):
        return True
    tokens, exchange = getattr(app, "tokens", None), getattr(app, "exchange", None)
    if tokens is not None and tokens.list(name):  # expired and revoked ones too
        return True
    if any(rule["tenant"] == name for item in getattr(exchange, "issuers", ())
           for rule in item.rules):  # fmt: skip
        return True
    if name in getattr(getattr(app, "limits", None), "tenants", {}):
        return True
    used = getattr(service.index, "tenant_was_served", None)
    return bool(callable(used) and used(name))


__all__ = ["names_any", "shared_subject", "taken"]
