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
    options = {"cwd": str(cwd), "env": dict(env), "capture_output": True, "timeout": 30}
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


def repository_overrides(binary: str, cwd: str | Path, env: Mapping[str, str]) -> tuple[str, ...]:
    """``-c`` arguments that neutralise every program the repository at *cwd* configures."""
    found: dict[str, str] = {}
    for key in _own_keys(binary, cwd, env):
        folded = key.lower()
        value = next((v for pattern, v in _PROGRAMS if pattern.fullmatch(folded)), None)
        if value is not None:
            found[key] = value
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
