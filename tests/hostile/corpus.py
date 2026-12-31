"""Varied inputs of calls that succeed: the suite's own, recorded while it runs.

``OPENTINE_HOSTILE_CORPUS=DIR pytest ... -p tests.hostile.corpus`` keeps, for the first
successful call of each leaf, its argv and a copy of the test's folder as it was before the
call. ``python -m tests.hostile --corpus DIR`` replays each call, then once per change to a
file it reads and per kind of damage to its repository.
"""

from __future__ import annotations

import functools
import json
import os
import shutil
from collections.abc import Iterator
from functools import partial
from pathlib import Path

from tests.hostile import attacks
from tests.hostile.cases import Case, rank

FOLDER = "OPENTINE_HOSTILE_CORPUS"
PER_LEAF = 1
MAX_FILES, MAX_BYTES = 1500, 4_000_000


def _root(argv: list[str], base: Path) -> Path | None:
    """The one test folder below *base* that the call works in."""
    for text in (os.getcwd(), *argv):
        if text.startswith(f"{base}/"):
            parts = Path(text).relative_to(base).parts
            depth = 2 if parts[0].startswith("popen-gw") else 1
            return base.joinpath(*parts[:depth])
    return None


def _small(root: Path) -> bool:
    count = size = 0
    for folder, _, files in os.walk(root):
        for name in files:
            count, size = count + 1, size + os.lstat(os.path.join(folder, name)).st_size
            if count > MAX_FILES or size > MAX_BYTES:
                return False
    return True


def pytest_configure(config) -> None:
    """Record while a suite runs (``-p tests.hostile.corpus``)."""
    if not (folder := os.environ.get(FOLDER)):
        return
    from opentine import cli
    from tests._cli_paths import RECORDER

    real, out = cli.main, Path(folder)

    @functools.wraps(real)
    def main(argv=None):
        base = config.getoption("basetemp") and Path(config.getoption("basetemp")).resolve()
        words = [str(a) for a in argv or ()]
        root = _root(words, base) if base and RECORDER.on else None
        if root is None or "--help" in words or not _small(root):
            return real(argv)
        before, held = set(RECORDER.reached), out / f"held-{os.getpid()}"
        shutil.rmtree(held, ignore_errors=True)
        try:
            shutil.copytree(root, held, symlinks=True)
        except (OSError, shutil.Error):  # it holds a FIFO, or a file nobody may read
            return real(argv)
        cwd, env = os.getcwd(), dict(os.environ)
        env = {k: v for k, v in env.items() if k.startswith("OPENTINE") or str(root) in v}
        env.pop(FOLDER, None)
        result = real(argv)
        _keep(out, held, {"argv": words, "root": str(root), "cwd": cwd, "env": env},
              RECORDER.reached - before)  # fmt: skip
        return result

    cli.main = main


def _keep(out: Path, held: Path, call: dict, reached: set[tuple[str, str]]) -> None:
    for leaf in {leaf for leaf, path in reached if path == "success"}:
        for number in range(PER_LEAF):
            slot = out / f"{leaf.replace(' ', '_')}.{number}"
            try:
                slot.mkdir()  # one worker takes it
            except FileExistsError:
                continue
            shutil.move(held, slot / "tree")
            (slot / "call.json").write_text(json.dumps({**call, "leaf": leaf}), encoding="utf-8")
            return


def _calls(folder: Path, box: Path) -> Iterator[tuple[dict, Path, list[str], str, dict]]:
    for path in sorted(folder.glob("*/call.json")):
        call = json.loads(path.read_text("utf-8"))

        def here(text: str, root: str = call["root"]) -> str:
            return text.replace(root, str(box))

        argv = [here(a) for a in call["argv"]]
        cwd = os.path.relpath(here(call["cwd"]), box)
        env = {k: here(v) for k, v in call["env"].items()}
        yield call, path.parent / "tree", argv, "." if cwd.startswith("..") else cwd, env


def _replace(rel: str, data: bytes | None, kind: str, w: Path) -> None:
    path = w / rel
    path.unlink()
    if data is None:
        attacks.FILES[kind](path)
    else:
        path.write_bytes(data)


def plan(folder: Path, box: Path, seed: int, count: int, index: int, total: int):
    """``(case, tree, cwd, env)`` for every recorded call and each change to its inputs."""
    for call, tree, argv, cwd, env in _calls(folder, box):
        prog = call["leaf"]
        chosen = [Case(prog, "recorded", argv)]
        for at, word in enumerate(argv[1:], 1):
            rel = os.path.relpath(box / cwd / word.rpartition("=")[2], box)
            source = tree / rel
            if rel.startswith("..") or source.is_symlink() or not source.is_file():
                continue
            for n, data in enumerate(attacks.mutations(source.read_bytes(), seed + at, count)):
                change = partial(_replace, rel, data, "")
                chosen.append(Case(prog, f"file{at}-changed{n}", argv, change))
            for kind in attacks.FILES:
                if kind != "huge":
                    change = partial(_replace, rel, None, kind)
                    chosen.append(Case(prog, f"file{at}-{kind}", argv, change))
        if attacks.stores(tree):
            for kind in attacks.REPO:
                damage = partial(attacks.damage, kind=kind)
                chosen.append(Case(prog, f"repo-{kind}", argv, damage))
        root = not hasattr(os, "geteuid") or os.geteuid() == 0
        for case in chosen:
            if rank(0, case) % total == index and not (root and case.kind == "repo-readonly"):
                yield case, tree, cwd, env
