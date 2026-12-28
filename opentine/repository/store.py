"""Filesystem-backed v3 object database, refs, and reflogs."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

from opentine import _codec
from opentine._format_v4 import v4_requested
from opentine._hash_tag import parse_oid
from opentine._v3_guards import guarded_redaction
from opentine.kernel import KernelError, ObjectEnvelope, validate_links
from opentine.redaction import redact_blob
from opentine.repository._annotations import validate_annotation_chain
from opentine.repository._config import config_bytes, read_config, storage_codec
from opentine.repository._discovery import find_repository
from opentine.repository._external import known as external_pointer
from opentine.repository._link_touch import touch_links
from opentine.repository._objects import iter_object_oids, present_links, store_envelope
from opentine.repository._paths import atomic_bytes as _atomic_bytes
from opentine.repository._paths import ensure_layout, internal_path, linklike
from opentine.repository._protected_refs import floor_check
from opentine.repository._ref_store import commit_ref, list_all_refs, read_ref_oid
from opentine.repository._refs import normalize_ref, validate_ref_oid, validate_ref_target
from opentine.repository._run_graph import validate_event_metrics, validate_run_graph
from opentine.repository._shallow import Fingerprint, read_shallow, shallow_fingerprint
from opentine.repository._storage import object_exists, read_object
from opentine.repository._write_batch import flush as flush_batch

if TYPE_CHECKING:
    from opentine.repository.ops import LogEntry, SemanticDiff
    from opentine.repository.verify import FsckResult

_UNSET = object()


class Repo:
    def __init__(self, tine_dir: str | Path):
        source = Path(tine_dir).expanduser()
        if linklike(source):
            raise KernelError("repository root cannot be a symlink")
        self.path = source.resolve()
        config = read_config(internal_path(self.path, "config.json"))
        self._storage_codec = storage_codec(config)
        self._shallow_cache: tuple[Fingerprint | None, frozenset[str]] | None = None

    @classmethod
    def init(
        cls, path: str | Path = ".", *, bare: bool = False, compression: str | None = "default"
    ) -> Self:
        """Create a repository, compressed (0.11+) and object format 4 (0.26).

        ``compression``: a codec (``"zstd"``, ``"zlib"``), ``None`` for the plain v1
        layout, or ``"default"`` (compressed unless ``OPENTINE_COMPRESS=0``). A
        legacy writer writes format 3. An existing repository keeps its descriptor."""
        root = Path(path).expanduser().resolve()
        tine = root if bare or root.name == ".tine" else root / ".tine"
        ensure_layout(tine)
        config = internal_path(tine, "config.json")
        if not config.exists():
            codec = _codec.wanted() if compression == "default" else compression
            _atomic_bytes(config, config_bytes(codec, v4=v4_requested()))
        return cls(tine)

    @classmethod
    def open(cls, path: str | Path = ".") -> Self:
        return cls(find_repository(path))

    @property
    def worktree(self) -> Path:
        return self.path.parent

    def _object_path(self, oid: str) -> Path:
        object_type, digest = parse_oid(oid)
        return internal_path(self.path, "objects", object_type, digest[:2], digest[2:])

    def has(self, oid: str) -> bool:
        return object_exists(self, oid)

    def _shallow_set(self) -> frozenset[str]:
        path = internal_path(self.path, "shallow")
        fingerprint = shallow_fingerprint(path)
        if self._shallow_cache is None or self._shallow_cache[0] != fingerprint:
            self._shallow_cache = read_shallow(path)
        return self._shallow_cache[1]

    def _invalidate_shallow(self) -> None:
        self._shallow_cache = None

    def shallow_oids(self) -> set[str]:
        return set(self._shallow_set())

    def _link_exists(self, oid: str) -> bool:
        return self.has(oid) or oid in self._shallow_set() or external_pointer(self, oid)

    def put(
        self,
        object_type: str,
        payload: Any,
        schema: int = 1,
        *,
        redact: bool = True,
    ) -> str:
        if redact and object_type == "blob":
            stored_payload = redact_blob(payload)
        else:
            stored_payload = guarded_redaction(payload, where=f"v3 {object_type!r}", redact=redact)
        envelope = ObjectEnvelope.create(object_type, stored_payload, schema)
        present = present_links(self, envelope)
        validate_annotation_chain(self, envelope)
        validate_event_metrics(envelope)
        validate_run_graph(self, envelope)
        return self._store_envelope(envelope, present)

    def _store_envelope(self, envelope: ObjectEnvelope,
                        present: frozenset[str] = frozenset()) -> str:  # fmt: skip
        return store_envelope(self, envelope, present)

    def get(self, oid: str) -> ObjectEnvelope:
        envelope = ObjectEnvelope.decode(read_object(self, oid), oid)
        validate_links(envelope, self._link_exists)
        validate_annotation_chain(self, envelope)
        validate_event_metrics(envelope)
        validate_run_graph(self, envelope)
        return envelope

    def raw(self, oid: str) -> bytes:
        return read_object(self, oid)

    def raw_size(self, oid: str) -> int:
        from opentine.repository._blob_io import stored_object_size

        return stored_object_size(self, oid)

    def iter_oids(self, *, limit: int | None = None, truncate: bool = False) -> list[str]:
        return iter_object_oids(self.path, limit=limit, truncate=truncate)

    _ref_name = staticmethod(normalize_ref)

    def read_ref(self, name: str) -> str | None:
        normalized = self._ref_name(name)
        value = read_ref_oid(self.path, normalized)
        if value is None:
            return None
        try:
            target = self.get(value)
        except (KernelError, KeyError, OSError) as exc:
            raise ValueError(f"repository object is unavailable: {value}") from exc
        validate_ref_target(normalized, target.object_type, target.payload())
        return value

    def update_ref(
        self,
        name: str,
        new_oid: str,
        expected_old: str | None | object = _UNSET,
        *,
        actor: str = "local",
    ) -> None:
        normalized = self._ref_name(name)
        validate_ref_oid(normalized, new_oid)
        target = self.get(new_oid)
        validate_ref_target(normalized, target.object_type, target.payload())
        floor_check(self, [(normalized, new_oid)])  # RSI-3: promotions/* meet the floor
        self._update_ref_validated(
            normalized,
            new_oid,
            target,
            expected_old=expected_old,
            actor=actor,
        )

    def _update_ref_validated(
        self,
        name: str,
        new_oid: str,
        target: ObjectEnvelope,
        expected_old: str | None | object = _UNSET,
        *,
        actor: str = "local",
        log: bool = True,
    ) -> None:
        normalized = self._ref_name(name)
        validate_ref_oid(normalized, new_oid)
        if target.oid != new_oid:
            raise KernelError("validated ref target does not match its object id")
        validate_ref_target(normalized, target.object_type, target.payload())
        flush_batch(self)  # P2: staged objects are durable before any ref names them
        touch_links(self, [new_oid])  # a ref is a link: tine prune must keep it
        expected: Any = None if expected_old is _UNSET else expected_old  # compared as it is
        commit_ref(
            self.path,
            normalized,
            new_oid,
            expected,
            expected_old is not _UNSET,
            actor,
            log=log,
        )

    def update_refs(
        self, updates: list[tuple[str, str, str | None]], *, actor: str = "local"
    ) -> None:
        """Move every compare-and-swap ``(ref, new_oid, expected_old)`` or none (``_ref_txn``).

        ``expected_old=None``: the ref must not exist. A crash is rolled forward."""
        from opentine.repository._ref_txn import update_refs

        rows = []
        for name, new_oid, expected_old in updates:
            normalized = self._ref_name(name)
            validate_ref_oid(normalized, new_oid)
            target = self.get(new_oid)
            validate_ref_target(normalized, target.object_type, target.payload())
            rows.append((normalized, new_oid, expected_old))
        floor_check(self, [(row[0], row[1]) for row in rows])
        touch_links(self, [row[1] for row in rows])
        update_refs(self.path, rows, actor)

    def recover_refs(self) -> list[str]:
        """Roll forward any ref transaction a crashed writer left; return its ids."""
        from opentine.repository._ref_txn import recover

        return recover(self.path)

    def list_refs(self) -> dict[str, str]:
        return list_all_refs(self.path)

    def fsck(self, *, deep: bool = True, **budget: Any) -> FsckResult:
        from opentine.repository.verify import fsck

        return fsck(self, deep=deep, **budget)

    verify = fsck

    def log(self, ref: str = "heads/main", *, limit: int | None = None) -> list[LogEntry]:
        from opentine.repository.ops import log

        return log(self, ref, limit=limit)

    def diff(self, left: str, right: str) -> SemanticDiff:
        from opentine.repository.ops import semantic_diff

        return semantic_diff(self, left, right)

    def pack(self, oids: list[str] | None = None) -> bytes:
        from opentine.repository.pack import MAX_PACK_OBJECTS, create_pack

        selected = self.iter_oids(limit=MAX_PACK_OBJECTS) if oids is None else oids
        return create_pack(self, selected)
