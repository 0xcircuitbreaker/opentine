"""Repository-level type rules for Git-shaped references."""

from __future__ import annotations

import errno
import functools
import re
from collections.abc import Callable
from typing import ParamSpec, TypeVar

from opentine.kernel import parse_oid

TYPED_REF_NAMESPACES = {
    "annotations": "annotation",
    "coord": "annotation",  # opentine-coord/1 tasks and mailboxes (0.43, opentine.coord)
    "experiments": "run",
    "heads": "run",
    "project": "blob",  # 0.46: the one ref project/manifest (opentine.project, SPEC 4.16)
    "promotions": "run",
    "runs": "run",  # imported runs, each under its own digest (tine import)
    "prompts": "blob",  # 0.47: opentine.prompt versions (SPEC 4.21)
    "memory": "blob",  # 0.47: opentine.memory notes (SPEC 4.22)
}
PROJECT_REF = "project/manifest"
_REF = re.compile(
    r"^(?:annotations|coord|heads|tags|experiments|promotions|project|prompts|memory|remotes|runs)/[a-z0-9._/-]+$"
)
_WINDOWS_NAMES = {"con", "prn", "aux", "nul"} | {
    f"{prefix}{number}" for prefix in ("com", "lpt") for number in range(1, 10)
}
MAX_REF_COMPONENT_BYTES = 240


def normalize_ref(name: str) -> str:
    if not isinstance(name, str):
        raise ValueError(f"invalid ref name: {name!r}")
    normalized = name.removeprefix("refs/")
    parts = normalized.split("/")
    if (
        not _REF.fullmatch(normalized)
        or len(normalized.encode("utf-8")) > 512
        or normalized != normalized.casefold()
        or any(
            part in {"", ".", ".."}
            or ".." in part
            or part.casefold().endswith(".lock")
            or part.endswith((".", " "))
            or part.split(".", 1)[0].casefold() in _WINDOWS_NAMES
            or len(part.encode("utf-8")) > MAX_REF_COMPONENT_BYTES
            for part in parts
        )
    ):
        raise ValueError(f"invalid ref name: {name!r}")
    return normalized


P = ParamSpec("P")
T = TypeVar("T")


class RefNameTooLong(ValueError):
    """A ref's file (or its lock) is a longer name than this filesystem allows."""

    reason = "ref-name-too-long"


def refuses_long_names(write: Callable[P, T]) -> Callable[P, T]:
    """Turn ENAMETOOLONG from a ref write into :class:`RefNameTooLong` (SEC-4).

    Every legal component fits the 255-byte name limit with its ``.lock`` or
    ``..lock`` suffix (lock stamps use fixed-length private names, ``_lockfile``),
    but a filesystem with a shorter limit still refuses: say so, with a code.
    """

    @functools.wraps(write)
    def guarded(*args: P.args, **kwargs: P.kwargs) -> T:
        try:
            return write(*args, **kwargs)
        except OSError as exc:
            if exc.errno != errno.ENAMETOOLONG and getattr(exc, "winerror", None) != 206:
                raise
            raise RefNameTooLong(
                "ref name is too long for this filesystem's file names; use a shorter name"
            ) from exc

    return guarded


def validate_ref_oid(name: str, oid: str) -> None:
    """Reject an impossible typed ref target before touching object storage."""
    object_type, _ = parse_oid(oid)
    namespace = name.removeprefix("refs/").partition("/")[0]
    expected = TYPED_REF_NAMESPACES.get(namespace)
    if expected and object_type != expected:
        raise ValueError(f"{namespace} refs require {expected} objects, got {object_type}")
    if namespace == "runs" and name.removeprefix("refs/") != own_run_ref(oid):
        raise ValueError(
            f"{name}: a runs/ ref is named by the digest of the run it holds and never moves; "
            "use heads/NAME for a name of your own"
        )


def own_run_ref(run_id: str) -> str:
    """``runs/<digest>``: the ref that holds *run_id* and nothing else."""
    return "runs/" + parse_oid(run_id)[1]


def is_own(name: str) -> bool:
    """Whether *name* is a ``runs/*`` ref, which holds one run for good."""
    return name.removeprefix("refs/").startswith("runs/")


def validate_ref_target(name: str, object_type: str, payload: object | None = None) -> None:
    namespace = name.removeprefix("refs/").partition("/")[0]
    expected = TYPED_REF_NAMESPACES.get(namespace)
    if expected and object_type != expected:
        raise ValueError(f"{namespace} refs require {expected} objects, got {object_type}")
    if namespace == "project":
        _project_target(name, payload)
    if namespace in ("prompts", "memory") and payload is not None:
        _registry_target(namespace, payload)
    if namespace == "annotations":
        if not isinstance(payload, dict) or not isinstance(payload.get("target_id"), str):
            raise ValueError("annotation refs require a run-targeted annotation")
        target_type, target_digest = parse_oid(payload["target_id"])
        suffix = name.removeprefix("refs/").partition("/")[2]
        if target_type != "run" or suffix != target_digest:
            raise ValueError("annotation ref name must match its target run")


def _registry_target(namespace: str, payload: object) -> None:
    """A ``prompts/`` or ``memory/`` ref names a well-formed record of its kind."""
    import json

    from opentine import _memory, _prompt

    check = _prompt.body if namespace == "prompts" else _memory.body
    try:
        check(json.loads(payload) if isinstance(payload, bytes) else payload)
    except ValueError as exc:
        raise ValueError(f"{namespace} refs must name a record of their kind: {exc}") from exc


def _project_target(name: str, payload: object) -> None:
    """``project/manifest`` is the only project ref; it names a well-formed manifest blob."""
    import json

    from opentine._project_rules import body

    if name.removeprefix("refs/") != PROJECT_REF:
        raise ValueError(f"the only project ref is {PROJECT_REF}")
    if payload is None:
        return
    try:
        body(json.loads(payload) if isinstance(payload, bytes) else payload)
    except ValueError as exc:
        raise ValueError(f"{PROJECT_REF} must name an opentine.project manifest: {exc}") from exc
