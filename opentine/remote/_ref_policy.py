"""Which ref moves need more than the ``update_ref`` permission.

Any writer could move ``promotions/*`` -- the refs a release pipeline deploys
from -- and re-point an existing ``tags/*`` ref at another run. By default both
now need the ``admin`` role: a promotion is an ``update_ref`` that also needs
``promote``, and moving or replacing a tag one that also needs ``retag``.
Creating a new tag stays a writer's (a CAS from "absent"). An operator relaxes
it with ``RoleAuthorizationPolicy(writer_promotes=True)`` (``tine serve
--writer-promotes``); a custom ``AuthorizationPolicy`` decides ``promote`` and
``retag`` itself.

``heads/*`` can also be made fast-forward-only (``RemoteService(
fast_forward_heads=True)``): a head may then move only to a run that descends
from the one it names -- a fork or resume of it (``forked_from``), or a run whose
events include every tip of it. Anything else is a rewrite, and needs
``force_update_ref`` (``admin``) plus an explicit ``force`` from the client; it is
audited as ``forced``. It is off by default because in opentine a head is usually
re-pointed at each new run, which does not continue the last one.
"""

from __future__ import annotations

from typing import Any

from opentine.repository._descent import MAX_DESCENT_STEPS as MAX_DESCENT_STEPS
from opentine.repository._descent import descends

PROMOTE = "promote"
RETAG = "retag"
FORCE = "force_update_ref"


def ref_permission(name: str, expected_old: str | None) -> str | None:
    """The extra action moving *name* from *expected_old* needs, if any."""
    if name.startswith("promotions/"):
        return PROMOTE
    if name.startswith("tags/") and expected_old is not None:
        return RETAG
    return None


def fast_forward_violation(
    repo: Any, name: str, old: str | None, new: str, *, enabled: bool
) -> bool:
    """True when *name* may only fast-forward and *old* -> *new* is not one."""
    if not enabled or not name.startswith("heads/") or old is None:
        return False
    return not descends(repo, old, new)
