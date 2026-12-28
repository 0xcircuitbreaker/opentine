"""Hostile input files, and damage to every ``.tine`` directory of a tree."""

from __future__ import annotations

import contextlib
import json
import os
import random
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path

from tests.hostile.text import ESC

#: No FIFO: one the caller names is theirs to feed (``--key-file <(command)``). The ones
#: a repository plants are in :data:`REPO`.
FILES: dict[str, Callable[[Path], object]] = {
    "empty": lambda p: p.write_bytes(b""),
    "binary": lambda p: p.write_bytes(random.Random(1).randbytes(4096)),
    "badutf8": lambda p: p.write_bytes(b'{"a":"\xff\xfe"}\n'),
    "null": lambda p: p.write_bytes(b"null"),
    "list": lambda p: p.write_bytes(b"[1,null,{}]"),
    "object": lambda p: p.write_bytes(b'{"schema":null,"items":3,"":[]}'),
    "deep": lambda p: p.write_bytes(b"[" * 200_000),
    "hugeint": lambda p: p.write_bytes(b'{"a":' + b"9" * 6000 + b"}"),
    "escjson": lambda p: p.write_text(json.dumps({"schema": ESC, "version": ESC, ESC: ESC})),
    "huge": lambda p: p.write_bytes(b'{"a":"' + b"A" * 40_000_000 + b'"}'),
    "symlink": lambda p: p.symlink_to("../outside/secret.txt"),
    "dangling": lambda p: p.symlink_to("../outside/created"),
    "dir": lambda p: p.mkdir(),
}
#: Names commands keep directly in ``.tine`` beside the object store.
DIRS = """log index query prune-quarantine lineage integrity fanouts holdouts tombstones txn labels
reviews feed-subs journal feed alerts dicts evals elicit trends issues worktrees signatures bisect
custody interp cases monitors organisms uplift fleet""".split()
NAMES = ("holds porcelain.json budget-ledger.lock shallow memory-team.json stop-policy.json "
         "project-locators.json project-fork.json unadopted").split()  # fmt: skip
STORE = ("objects", "refs", "logs", "packs", "indexes")


def stores(w: Path) -> list[Path]:
    """Every repository directory below *w* (a few are enough)."""
    return [
        p for p in sorted(w.rglob("*"))
        if p.is_dir() and not p.is_symlink() and (p / "objects").is_dir()
        and (p / "refs").is_dir() and (p / "config.json").is_file()
    ][:4]  # fmt: skip


def _files(root: Path) -> Iterator[Path]:
    yield from [p for p in sorted(root.rglob("*")) if p.is_file() and not p.is_symlink()][:60]


def _write(path: Path, data: bytes) -> None:
    os.chmod(path, 0o600)
    path.write_bytes(data)


def _truncate(s: Path) -> None:
    for p in _files(s / "objects"):
        _write(p, p.read_bytes()[: p.stat().st_size // 2])


def _swap(s: Path) -> None:
    files = list(_files(s / "objects"))
    data = [p.read_bytes() for p in files]
    for path, other in zip(files, data[1:] + data[:1], strict=True):
        _write(path, other)


def _bad_ref(s: Path) -> None:
    for p in _files(s / "refs"):
        p.write_text(f"run:sha256:{ESC}\n")


def _binary_ref(s: Path) -> None:
    for p in _files(s / "refs"):
        p.write_bytes(b"\xff\x00\xfe" * 50)


def _fifo_ref(s: Path) -> None:
    for p in _files(s / "refs"):
        p.unlink()
        os.mkfifo(p)


def _config(s: Path) -> None:
    for p in s.glob("config*"):
        p.write_text(json.dumps({"min_reader": ESC, "version": ESC, "storage": 3}))


def _meta(s: Path) -> None:
    """Every index, log and state file becomes odd JSON."""
    for p in list(_files(s)):
        if not {"objects", "refs"} & set(p.parts) and not p.name.startswith("config"):
            with contextlib.suppress(OSError):
                p.write_text(json.dumps({"schema": ESC, "a": [ESC]}) + "\n" + ESC + "\n[]\n")


def _victim(s: Path, name: str) -> Path:
    box = next(p for p in s.parents if (p / "outside").is_dir())
    return box / "outside" / "victimdir" / f"{s.parent.name}-{name.replace('/', '-')}"


def _link_store(s: Path) -> None:
    """The store's own folders become links to copies outside the working directory."""
    for name in ("refs/heads", "refs/tags", *STORE[2:], "objects"):
        folder = s / name
        if folder.is_dir() and not folder.is_symlink():
            shutil.copytree(folder, _victim(s, name))
            shutil.rmtree(folder)
            folder.symlink_to(_victim(s, name))


def _link_state(s: Path) -> None:
    """Every other name a command keeps in ``.tine`` becomes a link to outside."""
    for name in sorted({p.name for p in s.iterdir()} | set(DIRS) | set(NAMES)):
        path, target = s / name, _victim(s, name)
        if name in ("config.json", *STORE) or path.is_symlink():
            continue
        if path.is_dir():
            shutil.copytree(path, target)
            shutil.rmtree(path)
        elif name in DIRS and not path.exists():
            target.mkdir()
        else:
            target.write_bytes(path.read_bytes() if path.is_file() else b"victim\n")
            path.unlink(missing_ok=True)
        path.symlink_to(target)


def _read_only(s: Path) -> None:
    for folder in [s.parent, s, *(p for p in s.rglob("*") if p.is_dir())]:
        os.chmod(folder, 0o555)


REPO: dict[str, Callable[[Path], None]] = {
    "truncate": _truncate, "swap": _swap, "badref": _bad_ref, "binref": _binary_ref,
    "fiforef": _fifo_ref, "config": _config, "meta": _meta, "linkstore": _link_store,
    "linkstate": _link_state, "readonly": _read_only,
}  # fmt: skip


def damage(w: Path, kind: str) -> None:
    for store in stores(w):
        REPO[kind](store)


def mutations(data: bytes, seed: int, count: int) -> list[bytes]:
    """Type-confused variants of a JSON or JSON-lines document; flipped bytes of any other."""
    rng = random.Random(seed)
    try:
        documents = [json.loads(data)]
    except (ValueError, RecursionError):
        try:
            documents = [json.loads(line) for line in data.splitlines() if line.strip()]
        except (ValueError, RecursionError):
            return [_flip(data or b"x", rng) for _ in range(count)]
    return [_confuse(documents, rng) for _ in range(count)] if documents else []


def _flip(data: bytes, rng: random.Random) -> bytes:
    buf = bytearray(data)
    for _ in range(1 + rng.randrange(8)):
        buf[rng.randrange(len(buf))] = rng.randrange(256)
    return bytes(buf[: rng.randrange(1, len(buf) + 1)] if rng.random() < 0.4 else buf)


JUNK = [None, [], {}, "", ESC, -1, 1e308, 10**400, True, [[]], {"a": ESC}, "../../outside/x",
        "/etc/passwd", "\ud800", [None], {"": None}, float("nan"), "9" * 5000]  # fmt: skip


def _confuse(documents: list, rng: random.Random) -> bytes:
    documents = json.loads(json.dumps(documents))
    places, queue = [], [documents]
    while queue and len(places) < 4000:
        node = queue.pop()
        for key in list(node) if isinstance(node, dict) else range(len(node)):
            places.append((node, key))
            if isinstance(node[key], (dict, list)):
                queue.append(node[key])
    node, key = rng.choice(places)
    if rng.random() < 0.2 and isinstance(node, dict):
        del node[key]
    else:
        node[key] = rng.choice(JUNK)
    return "\n".join(map(json.dumps, documents)).encode()
