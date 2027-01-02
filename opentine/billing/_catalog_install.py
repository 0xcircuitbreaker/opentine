"""Installing a signed catalog between releases, in a file of its own.

``tine pricing update`` used to write ``pricing.json``, where a user's own unsigned
overlay lives. It now writes ``pricing-signed.json`` beside it. A signed file in the old
place is still read; an unsigned one, or any other file, is never overwritten.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

from opentine._canon import atomic_write_text
from opentine._config_home import config_dir
from opentine.billing import _catalog_trust as _trust
from opentine.billing._catalog_json import parse_catalog_json
from opentine.billing._catalog_verify import CatalogError

if TYPE_CHECKING:
    from opentine.billing.catalog import PricingCatalog

#: A catalog dated further ahead would refuse every later one as a rollback.
MAX_AHEAD = timedelta(days=1)


def installed_catalog_path() -> Path:
    """Where ``tine pricing update`` installs, honouring ``XDG_CONFIG_HOME``."""
    return config_dir("pricing-signed.json")


def _held(path: Path) -> PricingCatalog | None:
    from opentine.billing.catalog import PricingCatalog

    try:
        return PricingCatalog.load(path, require_signature=True) if path.exists() else None
    except CatalogError:
        return None  # a damaged file is nothing to roll back from


def _refuse_other(path: Path) -> None:
    """Refuse a file that is not a signed catalog: it may be the user's own prices."""
    from opentine.billing.catalog import PricingCatalog

    if not path.exists():
        return
    try:
        signed = PricingCatalog.load(path, require_signature=False).signed
    except CatalogError as exc:
        if os.path.abspath(path) == os.path.abspath(installed_catalog_path()):
            return  # this command's own file, damaged: installing repairs it
        raise CatalogError(
            f"refusing to overwrite {path}: it is not a valid signed catalog ({exc})"
        ) from exc
    if not signed:
        raise CatalogError(f"refusing to overwrite your own unsigned catalog {path}")


def install_catalog(
    data: bytes, path: str | Path, *, now: datetime | None = None
) -> PricingCatalog:
    """Write the signed catalog *data* to *path*, or refuse and change nothing."""
    from opentine.billing.catalog import BUNDLED_CATALOG, MAX_CATALOG_BYTES, PricingCatalog

    if len(data) > MAX_CATALOG_BYTES:
        raise CatalogError("pricing catalog exceeds maximum size")
    raw = parse_catalog_json(data, CatalogError)
    catalog = PricingCatalog.from_dict(raw, source=str(path), verify=True, require_signature=True)
    when = raw.get("generated_at") or "at no date"
    if catalog.generated_at is not None:
        if catalog.generated_at > (now or datetime.now(UTC)) + MAX_AHEAD:
            raise CatalogError(
                f"refusing a pricing catalog generated {when}: that is in the future"
            )
    for name, reference in (("bundled", BUNDLED_CATALOG), ("installed", Path(path))):
        held = _held(reference)
        if held is not None and _trust.rolls_back(catalog, (held.generated_at, held.hash)):
            raise CatalogError(
                f"refusing a pricing catalog generated {when}: the {name} catalog is newer "
                f"({held.generated_at}), and installing this one would roll prices back"
            )
    _refuse_other(Path(path))
    atomic_write_text(path, json.dumps(raw, indent=2, sort_keys=True) + "\n", fsync=True)
    return catalog


__all__ = ["MAX_AHEAD", "install_catalog", "installed_catalog_path"]
