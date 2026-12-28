"""The forked child that runs one command inside its sandbox."""

from __future__ import annotations

import io
import json
import os
import resource
import socket
import sys
import traceback
from pathlib import Path

MEMORY = 4 << 30


def _loopback_only() -> None:
    """Refuse any address but loopback, as a machine without a network does."""

    def local(address) -> bool:
        host = address[0] if isinstance(address, tuple) else "localhost"  # a Unix socket path
        return str(host).startswith("127.") or host in ("localhost", "::1", "")

    def guard(name: str) -> None:
        real = getattr(socket.socket, name)

        def call(self, *args):
            if not local(args[-1]):
                raise OSError(101, "Network is unreachable")
            return real(self, *args)

        setattr(socket.socket, name, call)

    for name in ("connect", "connect_ex", "sendto"):
        guard(name)
    lookup = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        if host is not None and not local((host.decode() if isinstance(host, bytes) else host,)):
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return lookup(host, *args, **kwargs)

    socket.getaddrinfo = getaddrinfo


class Terminal(io.TextIOWrapper):
    """Text output that reports a terminal, so the command cleans what a terminal gets."""

    def isatty(self) -> bool:
        return True


def _stream(path: Path, fd: int, errors: str) -> io.TextIOWrapper:
    os.dup2(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), fd)
    raw = open(fd, "wb", closefd=False)  # noqa: SIM115 - it lives as long as the child
    return Terminal(raw, encoding="utf-8", errors=errors)


def _note_exceptions(box: Path) -> None:
    """Record the class of every exception a command turned into one line."""
    from opentine.commands import errors

    classify = errors.classify

    def noted(exc):
        frames = traceback.extract_tb(exc.__traceback__)[-1:] if exc is not None else []
        own = [p for f in frames if (p := Path(f.filename).resolve()).is_file()]
        script = any((box / "w") in path.parents for path in own)
        if exc is not None and not script:  # `tine run` reports what the user's script raised
            where = [f"{Path(f.filename).name}:{f.lineno}" for f in frames]
            with open(box / "exceptions", "a", encoding="utf-8") as sink:
                sink.write(json.dumps([type(exc).__name__, where, str(exc)[:200]]) + "\n")
        return classify(exc)

    errors.classify = noted


def main(argv: list[str], box: Path, cwd: Path, env: dict[str, str]) -> None:
    """Run ``tine *argv*`` and exit with its status; never returns."""
    code = 1
    try:
        os.setsid()
        if sys.platform == "linux":
            resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
        sys.stdin = open(0, encoding="utf-8", closefd=False)  # noqa: SIM115
        sys.stdout = _stream(box / "stdout", 1, "surrogateescape")
        sys.stderr = _stream(box / "stderr", 2, "backslashreplace")
        os.environ.clear()
        os.environ.update(env)
        os.chdir(cwd)
        sys.argv = ["tine", *argv]
        _loopback_only()
        _note_exceptions(box)
        code = _command(argv)
        sys.stdout.flush()
        sys.stderr.flush()
    except BaseException:
        code = 120
        os.write(2, traceback.format_exc().encode("utf-8", "backslashreplace"))
    finally:
        os._exit(code)


def _command(argv: list[str]) -> int:
    from opentine import cli

    try:
        cli.main(argv)
    except SystemExit as exc:
        if isinstance(exc.code, str):
            sys.stderr.write(f"{exc.code}\n")
        return exc.code & 255 if isinstance(exc.code, int) else int(exc.code is not None)
    except BaseException:
        traceback.print_exc()
        return 1
    return 0
