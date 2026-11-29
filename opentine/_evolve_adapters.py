"""The optimizer adapter interface (0.98, experimental): checkpoint in, program DB out.

``tine lineage import|snapshot|resume-check --from NAME ARCHIVE`` read ARCHIVE
with the adapter NAME. The built-in adapters are ``openevolve``, ``shinka`` and
``dgm`` (:mod:`opentine._evolve_formats`). Any other NAME is a ``lineage``
plugin (entry-point group ``opentine.lineage_adapters``) that loads only under
the plugin allow-list (``tine plugins allow lineage NAME``, :mod:`opentine.plugins`);
it provides ``parse(members) -> program DB``. A plugin cannot shadow a built-in.

Whatever the adapter, the core reads the archive (:mod:`opentine._evolve_archive`:
no traversal, no links, size caps) before the adapter sees it, and checks what
the adapter returns against ``opentine-program-db/1`` (:mod:`opentine._evolve_db`),
including that it names its own framework.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine._evolve_archive import read
from opentine._evolve_db import ProgramDBError, check
from opentine._evolve_formats import READERS

BUILTIN = tuple(READERS)


def reader(name: str) -> Any:
    """The parse function of adapter *name* (a built-in, or an allowed plugin)."""
    if name in READERS:
        return READERS[name]
    from opentine import plugins

    try:
        return plugins.load("lineage", name).parse
    except plugins.PluginError as exc:
        raise ProgramDBError(f"adapter {name!r}: {exc}") from exc


def program_db(name: str, archive: Path | str) -> dict[str, Any]:
    """The checked program DB of *archive* read by adapter *name*."""
    members = read(archive)
    parse = reader(name)
    try:
        db = check(parse(members))
    except ProgramDBError:
        raise
    except Exception as exc:  # noqa: BLE001 - a plugin's failure is a refusal, not a crash
        raise ProgramDBError(f"adapter {name!r} could not read the archive: {exc}") from exc
    if db["framework"] != name:
        raise ProgramDBError(f"adapter {name!r} returned a {db['framework']!r} program DB")
    return db


__all__ = ["BUILTIN", "program_db", "reader"]
