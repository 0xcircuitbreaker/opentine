"""Read and change the storage version and codec in a repository's descriptor."""

from __future__ import annotations

from opentine.repository._autopack_format import pinned
from opentine.repository._config import (
    STORAGE_V3,
    STORAGE_VERSION,
    STORAGE_VERSIONS,
    V3_NOTE,
    read_config,
    rewrite_config,
    storage_codec,
    storage_version,
)
from opentine.repository._paths import internal_path
from opentine.repository._types import Json, Repo


def enable_storage(repo: Repo, codec: str) -> None:
    """Upgrade a version-1 descriptor to version 2 with *codec*, keeping other keys."""

    def change(config: Json) -> bool:
        plain = config.get("version") not in STORAGE_VERSIONS
        if plain:
            config.update(version=STORAGE_VERSION, storage={"compression": codec})
        return plain

    # Under config_lock (as every descriptor rewrite is): mark_v4 cannot race it.
    repo._storage_codec = storage_codec(rewrite_config(repo.path, change))


def set_storage_version(repo: Repo, version: int, codec: str) -> None:
    """Write descriptor *version* (2 or 3), keeping every other key."""

    def change(config: Json) -> bool:
        config.update(version=version, storage={"compression": codec})
        config.pop("note", None)
        config.update({"note": V3_NOTE} if version == STORAGE_V3 else {})
        if version != STORAGE_V3:  # 0.58: auto-pack never undoes a downgrade
            config["auto_pack"] = pinned(config.get("auto_pack"))
        return True

    rewrite_config(repo.path, change)
    repo._storage_codec = codec


def pack_format(repo: Repo) -> int:
    """The pack format a write uses now: 3 in a v3 repository, else 1 (never cached)."""
    descriptor = internal_path(repo.path, "config.json")
    return 3 if storage_version(read_config(descriptor)) == STORAGE_V3 else 1
