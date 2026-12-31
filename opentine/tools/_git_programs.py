"""The configuration and environment OpenTine runs git with.

:data:`HARDENED_CONFIG` switches off what one fixed name can start. The programs a
configuration names under a name of its own choosing (``filter.X.clean``,
``diff.X.textconv``, ``gpg.program``) cannot be listed in advance, so
:func:`repository_overrides` reads which of them the repository's *own*
configuration sets and overrides each. What the user set globally (a git-lfs filter,
a signing program) stays: it is the user's, not the repository's.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

#: Prepended to every git command line OpenTine starts (no network). An empty
#: ``core.fsmonitor`` reads as "off" on every git version; ``safe.bareRepository``
#: is ignored by git < 2.38; hooks resolve against the null device, so none run.
HARDENED_CONFIG = (
    "-c", "core.fsmonitor=",
    "-c", "safe.bareRepository=explicit",
    "-c", f"core.hooksPath={os.devnull}",
    "-c", "core.pager=cat",
    "-c", "diff.external=",
    "-c", "protocol.allow=never",
    "-c", "log.showSignature=false",
    "-c", "submodule.recurse=false",
    "-c", "diff.submodule=short",
)  # fmt: skip

#: Added when the shell policy opts in to network subcommands.
NETWORK_CONFIG = ("-c", "protocol.https.allow=always", "-c", "protocol.ssh.allow=always")

#: Environment git must never inherit, beyond every ``GIT_*`` name.
_ENV_DROP = frozenset({"PAGER", "EDITOR", "VISUAL", "LESS", "LESSOPEN", "LESSCLOSE"})
_ENV_PIN = {
    "GIT_NO_LAZY_FETCH": "1",  # a partial clone never fetches a missing object by itself
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_PAGER": "cat",
    "GIT_EDITOR": "true",
    "GIT_PROTOCOL_FROM_USER": "0",
}

#: Lowercase pattern of a key whose value git runs -> the harmless value. An empty
#: filter passes content through; a textconv of ``cat`` shows it unchanged.
_PROGRAMS = tuple((re.compile(pattern, re.DOTALL), value) for pattern, value in (
    (r"filter\..*\.(?:clean|smudge|process)", ""),
    (r"filter\..*\.required", "false"),
    (r"diff\..*\.textconv", "cat"),
    (r"diff\..*\.command", ""),
    (r"merge\..*\.driver", "false"),
    (r"gpg\.(?:.*\.)?program", "false"),
    (r"gpg\.ssh\.defaultkeycommand", "false"),
    (r"core\.sshcommand", "ssh"),
    (r"core\.askpass", ""),
    (r"core\.alternaterefscommand", "true"),
    (r"credential\.(?:.*\.)?helper", ""),
    (r"remote\..*\.uploadpack", "git-upload-pack"),
    (r"remote\..*\.receivepack", "git-receive-pack"),
    (r"submodule\..*\.update", "none"),
    (r"trailer\..*\.(?:command|cmd)", "true"),
    (r"tar\..*\.command", "cat"),
    (r"hook\..*\.command", "true"),
    (r"interactive\.difffilter", "cat"),
    (r"pager\..*", "false"),
))  # fmt: skip
_MAX_OVERRIDES = 200
_MAX_REPOSITORIES = 1000
#: What a hook's git passes on to name its repository; a submodule has its own.
_REPOSITORY_ENV = frozenset({"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"})


def hardened_config(*, network: bool = False) -> tuple[str, ...]:
    return HARDENED_CONFIG + (NETWORK_CONFIG if network else ())


def git_env(base: Mapping[str, str], *, protocols: str = "") -> dict[str, str]:
    """*base* without ``GIT_*``, pager or editor variables, plus the pinned ones.

    *protocols* (``"https:ssh"``) are the only transports git may use, whatever any
    ``protocol.*.allow`` says: none by default.
    """
    kept = {
        name: value
        for name, value in base.items()
        if not name.upper().startswith("GIT_") and name.upper() not in _ENV_DROP
    }
    return {**kept, **_ENV_PIN, "GIT_ALLOW_PROTOCOL": protocols}


class GitConfigRefused(RuntimeError):
    """The repository's configuration could not be read, or names a key we cannot override."""


def _own_keys(binary: str, cwd: str | Path, env: Mapping[str, str]) -> list[str]:
    """The keys the repository's own configuration (and what it includes) sets."""
    base = [binary, *HARDENED_CONFIG, "config", "--includes", "-z"]
    options: dict[str, Any] = {
        "cwd": str(cwd),
        "env": dict(env),
        "capture_output": True,
        "timeout": 30,
    }
    try:
        done = subprocess.run([*base, "--show-scope", "--list"], check=False, **options)
        if done.returncode == 0:
            fields = done.stdout.decode("utf-8", "replace").split("\0")
            rows = zip(fields[::2], fields[1::2])
            return [
                item.split("\n", 1)[0] for scope, item in rows if scope in ("local", "worktree")
            ]
        # git before 2.26 cannot say whose a key is: treat every one as the repository's.
        done = subprocess.run([*base, "--list"], check=False, **options)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitConfigRefused(f"git config failed: {exc}") from None
    if done.returncode:
        detail = done.stderr.decode("utf-8", "replace").strip()[:300]
        raise GitConfigRefused(f"the repository's git configuration cannot be read: {detail}")
    return [item.split("\n", 1)[0] for item in done.stdout.decode("utf-8", "replace").split("\0")]


def _gitlinks(binary: str, cwd: Path, env: Mapping[str, str]) -> list[Path]:
    """The checked-out submodules in the index: ``git status``, ``diff`` and ``add`` start a
    git in each, which reads that repository's own configuration."""
    command = [binary, *HARDENED_CONFIG, "ls-files", "--stage", "-z", "--", ":/"]
    try:
        done = subprocess.run(command, cwd=str(cwd), env=dict(env), capture_output=True,
                              timeout=30, check=False)  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitConfigRefused(f"git ls-files failed: {exc}") from None
    rows = (row.partition(b"\t") for row in done.stdout.split(b"\0") if row[:7] == b"160000 ")
    paths = (cwd / os.fsdecode(name) for _, _, name in rows)
    return [path for path in paths if os.path.lexists(path / ".git")]


def _check_worktree(binary: str, cwd: Path, env: Mapping[str, str]) -> None:
    """``core.worktree`` may only name the directory that holds the ``.git`` git found."""
    command = [binary, *HARDENED_CONFIG, "rev-parse", "--show-toplevel"]
    try:
        done = subprocess.run(command, cwd=str(cwd), env=dict(env), capture_output=True,
                              timeout=30, check=False)  # fmt: skip
        here = cwd.resolve()
        holder = next((p for p in (here, *here.parents) if os.path.lexists(p / ".git")), None)
        top = os.fsdecode(done.stdout).rstrip("\r\n")
        same = done.returncode == 0 and holder is not None and os.path.samefile(top, holder)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        raise GitConfigRefused(f"git rev-parse failed: {exc}") from None
    if not same:
        raise GitConfigRefused("the repository's core.worktree names another directory")


def repository_overrides(binary: str, cwd: str | Path, env: Mapping[str, str]) -> tuple[str, ...]:
    """``-c`` arguments that neutralise every program the repository at *cwd* configures, or
    a submodule checked out in it: git hands its ``-c`` settings on to those."""
    found: dict[str, str] = {}
    queue, seen = [(Path(cwd), env)], 0
    inner = {name: value for name, value in env.items() if name not in _REPOSITORY_ENV}
    while queue:
        where, own = queue.pop()
        seen += 1
        for key in _own_keys(binary, where, own):
            folded = key.lower()
            value = next((v for pattern, v in _PROGRAMS if pattern.fullmatch(folded)), None)
            if value is not None:
                found[key] = value
            elif folded == "core.worktree" and not _REPOSITORY_ENV & set(own):
                _check_worktree(binary, where, own)
        queue += [(path, inner) for path in _gitlinks(binary, where, own)]
        if seen + len(queue) > _MAX_REPOSITORIES:
            raise GitConfigRefused(f"more than {_MAX_REPOSITORIES} submodules are checked out")
    if len(found) > _MAX_OVERRIDES or any("=" in key or "\ufffd" in key for key in found):
        raise GitConfigRefused("the repository configures programs git cannot be told to skip")
    return tuple(part for key, value in found.items() for part in ("-c", f"{key}={value}"))


__all__ = [
    "GitConfigRefused",
    "HARDENED_CONFIG",
    "NETWORK_CONFIG",
    "git_env",
    "hardened_config",
    "repository_overrides",
]
