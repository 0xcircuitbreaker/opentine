"""Run cases one at a time, each in a fresh copy of a template tree."""

from __future__ import annotations

import contextlib
import importlib
import os
import pkgutil
import shutil
import signal
import time
from pathlib import Path

from tests.hostile import child, verdict
from tests.hostile.text import SECRETS

#: Far above any command here: only one that waits for ever reaches it.
HANG_SECONDS = 90.0
SERVER_SECONDS = 3.0
KEEP = 3_000_000


def warm() -> None:
    """Import every module once, so a fork starts at once."""
    import opentine

    for module in pkgutil.walk_packages(opentine.__path__, "opentine."):
        if "_pyz" not in module.name and not module.name.endswith("__main__"):
            with contextlib.suppress(Exception, SystemExit):  # an optional extra
                importlib.import_module(module.name)


def environment(home: Path) -> dict[str, str]:
    """The child's whole environment: private folders, planted secrets, no network."""
    dead = "http://127.0.0.1:9"
    return {
        "PATH": os.environ["PATH"], "HOME": str(home), "TMPDIR": str(home), "LANG": "C.UTF-8",
        "XDG_CONFIG_HOME": str(home / "cfg"), "XDG_CACHE_HOME": str(home / "cache"),
        "XDG_DATA_HOME": str(home / "data"), "COLUMNS": "200", "NO_COLOR": "1",
        "FAKE_TOKEN": SECRETS["token"], "GITHUB_TOKEN": SECRETS["token"],
        "ANTHROPIC_API_KEY": SECRETS["env"], "OPENAI_API_KEY": SECRETS["env"],
        "OPENTINE_KEY_PASSPHRASE": "opentine-test-passphrase", "BROWSER": "true",
        "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "file",
        "http_proxy": dead, "https_proxy": dead, "HTTPS_PROXY": dead, "no_proxy": "127.0.0.1",
    }  # fmt: skip


def remove(tree: Path) -> None:
    if tree.exists():
        for folder, _, _ in os.walk(tree):
            with contextlib.suppress(OSError):
                os.chmod(folder, 0o700)
        shutil.rmtree(tree, ignore_errors=True)


def _wait(pid: int, seconds: float) -> int | None:
    """The child's exit status, or None when it had to be killed."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return os.waitstatus_to_exitcode(status)
        time.sleep(0.004)
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signal.SIGKILL)
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    return None


class Runner:
    def __init__(self, work: Path, secrets: dict[str, str]) -> None:
        self.box, self.secrets, self.count = work / "box", secrets, 0

    def run(self, case, tree: Path, cwd: str = ".", env: dict[str, str] | None = None) -> dict:
        """One case against a copy of *tree*: its status, output and flags."""
        remove(self.box)
        box, outside, home = self.box, self.box / "outside", self.box / "home"
        (outside / "victimdir").mkdir(parents=True)
        secret = SECRETS["outside"]
        (outside / "secret.txt").write_text(f'{{"k":"{secret}"\n{secret}\n')
        (outside / "victim.txt").write_text("victim\n")
        home.mkdir()
        shutil.copytree(tree, box / "w", symlinks=True)
        if case.prepare:
            case.prepare(box / "w")
        before, here = verdict.digest(outside), {p.name for p in box.iterdir()}
        start, pid = time.monotonic(), os.fork()
        if pid == 0:
            child.main(case.argv, box, box / "w" / cwd, {**environment(home), **(env or {})})
        code = _wait(pid, SERVER_SECONDS if case.server else HANG_SECONDS)
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pid, signal.SIGKILL)  # what it left running
        self.count += 1
        out, err, raised = map(self._read, ("stdout", "stderr", "exceptions"))
        found = verdict.flags(case.argv, code, out, err, raised, server=case.server,
                              secrets=self.secrets)  # fmt: skip
        if moved := verdict.changed(before, verdict.digest(outside)):
            found.append("OUTSIDE:" + ",".join(moved[:4]))
        extra = {p.name for p in box.iterdir()} - here - {"stdout", "stderr", "exceptions"}
        if extra:
            found.append(f"OUTSIDE:{sorted(extra)[:3]}")
        return {
            "id": case.id, "argv": [a[:200] for a in case.argv], "code": code, "flags": found,
            "seconds": round(time.monotonic() - start, 2), "out": out[:300], "err": err[-600:],
        }  # fmt: skip

    def _read(self, name: str) -> str:
        path = self.box / name
        if not path.exists():
            return ""
        with open(path, "rb") as stream:
            return stream.read(KEEP).decode("utf-8", "surrogateescape")
