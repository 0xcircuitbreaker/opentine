"""Readers of refs and lock stamps must never block a concurrent writer on Windows.

A plain ``open`` on Windows omits ``FILE_SHARE_DELETE``, so a reader made the
lock holder's ``os.replace``/``unlink`` fail with a sharing violation and sit in
backoff with the ref lock held; sixteen writers polling one ref starved each
other past the stress test's limit. Every read in the update path now goes
through :func:`opentine.repository._winshare.open_read_fd`. Off Windows that is
an ``os.open`` bound at import, so a plain read-only ``os.open`` of a ref or a
lock seen here is exactly a reader that would block a writer on Windows.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path

from opentine import Repo
from opentine.repository import _lockfile, _winshare


def _record_plain_reads(monkeypatch, root: Path) -> list[str]:
    plain: list[str] = []
    real = os.open

    def recording(path, flags, *args, **kwargs):
        name = os.fspath(path)
        reading = not flags & (os.O_WRONLY | os.O_RDWR)
        # Directories are opened only to fsync them, which Windows never does.
        if reading and name.startswith(str(root)) and not os.path.isdir(name):
            plain.append(name)
        return real(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", recording)
    return plain


def test_ref_reads_and_updates_use_only_shared_read_handles(tmp_path, monkeypatch):
    repo = Repo.init(tmp_path / "repo")
    refs = Path(repo.path) / "refs"
    plain = _record_plain_reads(monkeypatch, refs)
    barrier = threading.Barrier(4)
    errors: list[BaseException] = []

    def work(who: int) -> None:
        try:
            barrier.wait()
            for i in range(10):

                def rebase(current, i=i):
                    return repo.put("blob", f"{current}|{who}:{i}".encode("ascii"))

                repo.update_ref_rebase("tags/shared", rebase, actor=f"w{who}")
                repo.read_ref("tags/shared")
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert plain == []


def test_a_lock_stamp_check_uses_a_shared_read_handle(tmp_path, monkeypatch):
    lock = tmp_path / "t.lock"
    lock.write_bytes(_lockfile.stamp())  # this live process: never provably dead
    opened: list[str] = []
    real = _winshare._shared_open

    def shared(path, flags, *args):
        opened.append(os.fspath(path))
        return real(path, flags, *args)

    monkeypatch.setattr(_winshare, "_shared_open", shared)
    plain = _record_plain_reads(monkeypatch, tmp_path)
    assert not _lockfile.provably_dead(lock)
    assert opened == [str(lock)]
    assert plain == []
