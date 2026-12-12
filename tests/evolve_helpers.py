"""Shared set-up for the 0.98 optimizer adapter tests: a repository with pinned roles,
keys, and the committed checkpoint fixtures unpacked into editable trees."""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from pathlib import Path

from opentine import cli
from opentine import schemas as _schemas
from opentine.repository import Repo
from tests.promote_helpers import fingerprint, write_key

FIX = Path(__file__).parent / "fixtures" / "evolve"
ARCHIVES = {"openevolve": FIX / "openevolve.zip", "shinka": FIX / "shinka.tar.gz",
            "dgm": FIX / "dgm.tar"}  # fmt: skip
RUN = "run:sha256:" + "ab" * 32
AT = "2027-05-01T10:00:00Z"
SEEDS = {"runner": "c7" * 32, "optimizer": "07" * 32, "stranger": "57" * 32, "curator": "a7" * 32}


def world(tmp_path: Path, monkeypatch, *, pin: bool = True) -> Path:
    """A repository at ``tmp_path/r`` with runner and optimizer pinned, and key files."""
    from tests.key_roles_helpers import pin_roles

    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    roles = {r: [fingerprint(SEEDS[r])] for r in ("runner", "optimizer")}
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    if pin:
        pin_roles(repo.path)
    for who, seed in SEEDS.items():
        write_key(tmp_path / f"{who}.key", seed)
    return tmp_path / "r"


def members(name: str) -> dict[str, bytes]:
    from opentine._evolve_archive import read

    return read(ARCHIVES[name])


def write_tree(root: Path, files: dict[str, bytes]) -> Path:
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return root


def write_zip(path: Path, files: list[tuple[str, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in files:
            info = zipfile.ZipInfo(name)
            info.filename = name  # keep the raw name: on Windows ZipInfo turns a backslash into "/"
            archive.writestr(info, data)
    return path


def write_tar(path: Path, entries: list[tarfile.TarInfo | tuple[str, bytes]]) -> Path:
    with tarfile.open(path, "w") as archive:
        for entry in entries:
            if isinstance(entry, tarfile.TarInfo):
                archive.addfile(entry)
            else:
                info = tarfile.TarInfo(entry[0])
                info.size = len(entry[1])
                archive.addfile(info, io.BytesIO(entry[1]))
    return path


def tine(capsys, *argv: str) -> tuple[int, dict]:
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else 1
    out = capsys.readouterr().out
    body = json.loads(out) if out.strip().startswith("{") else {}
    if body and "error" not in body:
        assert _schemas.validate_output(body) == [], body
    return code, body


def lineage(capsys, verb: str, name: str, archive: Path, *extra: str) -> tuple[int, dict]:
    if verb == "resume-check" and "--run" not in extra:
        extra = (*extra, "--run", RUN)
    return tine(capsys, "lineage", verb, str(archive), "--from", name, "--repo", "r", "--json",
                *extra)  # fmt: skip


def signed(capsys, verb: str, name: str, archive: Path, who: str = "runner") -> tuple[int, dict]:
    return lineage(capsys, verb, name, archive, "--run", RUN, "--key", f"{who}.key", "--at", AT)


__all__ = ["ARCHIVES", "AT", "FIX", "RUN", "SEEDS", "lineage", "members", "signed", "tine",
           "world", "write_tar", "write_tree", "write_zip"]  # fmt: skip
