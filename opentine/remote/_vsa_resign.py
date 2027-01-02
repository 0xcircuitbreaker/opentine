"""Re-sign confirmed admission VSAs under a new server key, into a new folder.

A signature cannot be taken back: every copy of a wrong record stays valid for as long
as a gate trusts the key that signed it. So the good records move to a new key and the
gates stop trusting the old one. The statement is signed again byte for byte -- its
time, policy and levels are still those of the original decision -- and the old files
are only read.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import uuid
from collections.abc import Iterable, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any

from opentine._canon import _fsync_dir, full_fsync
from opentine._canon_json import compact_sorted_ascii
from opentine._signing_keys import load_ed25519_private
from opentine._usage_error import UsageError
from opentine._webhook_sig import b64url, key_id
from opentine.intoto import sign_statement
from opentine.remote._vsa_records import CONFIRMED, Record, read_bytes, statement_of
from opentine.repository._winretry import retry


def check_target(source: str | Path, output: str | Path) -> None:
    """Refuse an output path that exists, or that is inside *source*."""
    target = Path(output)
    if not Path(source).is_dir():
        raise FileNotFoundError(f"no VSA folder at {source}")
    if os.path.lexists(target):
        raise UsageError(f"{target} already exists; name a new folder")
    resolved = target.resolve()
    for folder in (resolved, *resolved.parents):
        if folder.exists() and folder.samefile(source):
            raise UsageError(f"{target} is inside the folder being checked; name one outside it")


def check_new_key(private: Any, old: Sequence[bytes]) -> bytes:
    """The new public key, which must not be an old one."""
    raw = load_ed25519_private(private).public_key().public_bytes_raw()
    if raw in old:
        raise UsageError("the new key is the old key; copies of bad records would stay valid")
    return raw


def resign(
    source: str | Path, output: str | Path, records: Iterable[Record], private: Any
) -> dict[str, Any]:
    """Write each confirmed record to *output*; the new key as a gate pins it.

    The folder appears under its name only once it is complete and on disk.
    """
    target = Path(output)
    made = [folder for folder in target.parents if not folder.exists()]
    partial = target.with_name(f".{target.name}.{uuid.uuid4().hex[:12]}.partial")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        partial.mkdir()
        written = _write(Path(source), partial, records, private)
        _fsync_dir(partial)
        retry(lambda: partial.rename(target))
        for folder in (target, *made):
            _fsync_dir(folder.parent)
    except BaseException:
        shutil.rmtree(partial, ignore_errors=True)
        for folder in made:
            with suppress(OSError):  # someone else may have put something there
                folder.rmdir()
        raise
    raw = load_ed25519_private(private).public_key().public_bytes_raw()
    return {"path": os.path.abspath(target), "written": written,
            "kid": key_id(raw), "public_key": b64url(raw)}  # fmt: skip


def _write(base: Path, target: Path, records: Iterable[Record], private: Any) -> int:
    written, folders = 0, set()
    for record in records:
        if record.state != CONFIRMED:
            continue
        data = read_bytes(base / record.tenant / record.file)
        if hashlib.sha256(data).hexdigest() != record.file[:64]:
            raise ValueError(f"{record.tenant}/{record.file} changed during the check")
        body = compact_sorted_ascii(sign_statement(statement_of(data)[0], private))
        folder = target / record.tenant
        folder.mkdir(exist_ok=True)
        with open(folder / f"{hashlib.sha256(body).hexdigest()}.json", "xb") as handle:
            handle.write(body)
            handle.flush()
            full_fsync(handle.fileno())
        folders.add(folder)
        written += 1
    for folder in folders:
        _fsync_dir(folder)
    return written


__all__ = ["check_new_key", "check_target", "resign"]
