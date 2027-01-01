"""The admission VSAs in a ``--vsa-dir``, read back strictly.

:func:`read_records` reads ``DIR/<tenant>/<sha256>.json`` and accepts exactly what
``_vsa.directory_sink`` writes: the same JSON bytes under their own digest, in the
folder of the tenant the statement names. Everything else found there is an
``invalid`` record with the reason; it keeps what its statement says, because it may
still be the record of a push. A file that no longer says which one, whatever its name,
is ``damaged``. Links are never followed.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import stat
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from opentine import _json_shallow
from opentine._canon_json import compact_sorted_ascii
from opentine._usage_error import UsageError
from opentine._utc import parse_ms, rfc3339_ms
from opentine._vsa_verify import PAYLOAD_TYPE, classify
from opentine._vsa_verify import _statement as vsa_statement
from opentine.kernel import canonical_json, parse_oid
from opentine.remote.backend import valid_tenant
from opentine.repository._paths import linklike
from opentine.repository._refs import normalize_ref

CONFIRMED, UNSUPPORTED, UNDETERMINED, INVALID = (
    "confirmed", "unsupported", "undetermined", "invalid",
)  # fmt: skip
#: Worst first.
STATES = (INVALID, UNSUPPORTED, UNDETERMINED, CONFIRMED)
MAX_RECORD_BYTES = 1 << 20
MAX_RECORDS = 100_000
#: Files a desktop leaves in a folder; every other one may have been a record.
_HARMLESS = frozenset({".ds_store", "thumbs.db", "desktop.ini"})
#: Seconds to wait for a running server to finish the files it was writing.
SETTLE = 0.5
_NAME = re.compile(r"[0-9a-f]{64}\.json")
_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_BINARY", 0)
)


@dataclass(slots=True)
class Record:
    tenant: str
    file: str
    state: str = ""
    reason: str = ""
    ref: str = ""
    oid: str = ""
    time: str = ""
    policy: str = ""
    #: ``time`` in seconds since the epoch.
    stamp: int = 0
    signed: bool = False
    #: The signature held under a given key.
    verified: bool = False
    #: The tenant the statement names, and the SHA-256 of the file.
    owner: str = ""
    digest: str = ""

    @property
    def damaged(self) -> bool:
        """Whether this may hide a record: what it says, if anything, cannot be trusted."""
        if self.ref:
            return self.digest != self.file[:64]
        # Without a digest it is a link, a folder, or too large to read.
        return not self.digest or self.file.lower() not in _HARMLESS


class _Invalid(ValueError):
    pass


def read_bytes(path: Path) -> bytes:
    """*path*'s bytes, never through a link and never more than a record holds."""
    try:
        fd = os.open(path, _FLAGS)
    except OSError as exc:
        if path.is_symlink():
            raise _Invalid("is a link") from exc
        raise
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _Invalid("is not a regular file")
        data = handle.read(MAX_RECORD_BYTES + 1)
    if len(data) > MAX_RECORD_BYTES:
        raise _Invalid("is too large for a record")
    return data


def statement_of(data: bytes) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """``(statement, its envelope or None)`` of a record's bytes, or ``ValueError``."""
    try:
        document = _json_shallow.loads(data)
        if not isinstance(document, dict) or compact_sorted_ascii(document) != data:
            raise ValueError
        if document.get("payloadType") != PAYLOAD_TYPE:
            body, envelope = canonical_json(document), None
        else:
            body, envelope = base64.b64decode(document["payload"], validate=True), document
        statement = vsa_statement(body)
        if statement is None or canonical_json(statement) != body:
            raise ValueError
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise _Invalid("is not a VSA as the server writes it") from exc
    return statement, envelope


def _describe(record: Record, statement: dict[str, Any]) -> None:
    """Take over what *statement* says, all of it or nothing."""
    subject, predicate = statement["subject"][0], statement["predicate"]
    try:
        oid, when, policy = subject["name"], predicate["timeVerified"], predicate["policy"]["uri"]
        milliseconds = parse_ms(when)
        scheme, _, where = predicate["resourceUri"].partition("://")
        owner, _, ref = where.partition("/")
        if (
            scheme != "tine"
            or parse_oid(oid)[1] != subject["digest"]["sha256"]
            or normalize_ref(ref) != ref
            or rfc3339_ms(milliseconds) != when
        ):
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise _Invalid("does not name one object, ref and time") from exc
    record.oid, record.time, record.policy, record.ref = oid, when, policy, ref
    record.owner, record.stamp = owner, milliseconds // 1000


def _signed_by(envelope: dict[str, Any], key: bytes, sha: str) -> bool:
    return classify(envelope, key, sha) not in ("malformed", "bad-signature")


def _fill(record: Record, path: Path, keys: Sequence[bytes], new_key: bytes | None) -> None:
    """Read *path* into *record*; the first thing wrong with it is an ``_Invalid``."""
    data = read_bytes(path)
    record.digest = hashlib.sha256(data).hexdigest()
    wrong = ""
    if not record.tenant:
        wrong = "is not in a tenant's folder"
    elif not _NAME.fullmatch(record.file):
        wrong = "is not named <sha256>.json"
    elif record.digest != record.file[:64]:
        wrong = "does not match its file name"
    try:
        statement, envelope = statement_of(data)
        _describe(record, statement)
    except _Invalid as exc:
        raise _Invalid(wrong or str(exc)) from exc
    sha = statement["subject"][0]["digest"]["sha256"]
    record.signed = envelope is not None
    if envelope is not None and new_key and _signed_by(envelope, new_key, sha):
        raise UsageError("the new key has already signed records in this folder; make a fresh one")
    if wrong:
        raise _Invalid(wrong)
    if statement["predicate"].get("verificationResult") != "PASSED":
        raise _Invalid("does not say that the push passed")
    if record.owner != record.tenant:
        raise _Invalid("names another tenant than its folder")
    if envelope is not None and keys:
        if not any(_signed_by(envelope, key, sha) for key in keys):
            raise _Invalid("has a signature that no given key verifies; give every key the "
                           "server has used")  # fmt: skip
        record.verified = True


def _read(folder: str, file: str, problem: str, base: Path, *given: Any) -> Record:
    record = Record(folder, file)
    try:
        if problem:
            raise _Invalid(problem)
        _fill(record, base / folder / file, *given)
    except _Invalid as exc:
        record.state, record.reason = INVALID, str(exc)
    return record


def _torn(record: Record) -> bool:
    """Whether the server may still be writing this file, which it does in place."""
    return bool(_NAME.fullmatch(record.file)) and record.digest not in ("", record.file[:64])


def _entries(folder: Path) -> Iterator[os.DirEntry[str]]:
    with os.scandir(folder) as entries:
        yield from entries


def _files(base: Path) -> Iterator[tuple[str, str, str]]:
    """``(tenant, file, problem)`` for everything in *base*, unsorted."""
    for entry in _entries(base):
        if linklike(Path(entry.path)):
            yield "", entry.name, "is a link"
        elif not entry.is_dir(follow_symlinks=False):
            yield "", entry.name, "" if entry.is_file() else "is not a tenant's folder"
        else:
            try:
                valid_tenant(entry.name)
            except ValueError:
                yield "", entry.name, "is not a tenant's folder"
                continue
            for file in _entries(Path(entry.path)):
                plain = file.is_file(follow_symlinks=False)
                yield entry.name, file.name, "" if plain else "is not a regular file"


def read_records(
    root: str | Path,
    keys: Sequence[bytes] = (),
    *,
    tenant: str | None = None,
    new_key: bytes | None = None,
) -> list[Record]:
    """Every record under *root*; ``state`` is set only on an invalid one.

    With *tenant*, only what is in its folder, names it, or is in no tenant's folder.
    A record that *new_key* signed is a ``UsageError``: gates are about to trust that key.
    """
    base = Path(root)
    if not base.is_dir():
        raise FileNotFoundError(f"no VSA folder at {base}")
    records: list[Record] = []
    for folder, file, problem in _files(base):
        if tenant is None and len(records) >= MAX_RECORDS:
            raise ValueError(
                f"more than {MAX_RECORDS} records; check one tenant at a time with --tenant"
            )
        record = _read(folder, file, problem, base, keys, new_key)
        if tenant is None or folder in (tenant, "") or record.owner == tenant:
            records.append(record)
    if any(map(_torn, records)):
        time.sleep(SETTLE)
        records = [_read(r.tenant, r.file, "", base, keys, new_key) if _torn(r) else r
                   for r in records]  # fmt: skip
    if records and all(not r.tenant and _NAME.fullmatch(r.file) for r in records):
        raise UsageError(f"{base} holds records itself; give the folder above it, which has "
                         "one folder per tenant")  # fmt: skip
    return sorted(records, key=lambda r: (r.tenant, r.stamp, r.file))
