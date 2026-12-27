"""Which paths ``tine rewind`` may write: what a file system makes of a name.

A run's recorded paths and a snapshot's entries are untrusted text. Two kinds of
file are refused by default because writing one is more than restoring content:

* version-control and CI files (``--allow-control-dirs``): a hook or a workflow
  is code somebody else runs;
* agent and editor configuration (``--allow-agent-config``): ``.claude``,
  ``.mcp.json``, ``.vscode``, ``.envrc`` and the like start commands or grant an
  agent permissions when the folder is next opened.

Names are compared the way file systems resolve them, on every platform, so a
tree made on one machine cannot plant ``.git`` on another: case is folded,
trailing dots and spaces, an NTFS stream suffix and the code points HFS+ ignores
are dropped, and 8.3 short names (``GIT~1``, ``CLAUDE~1``) count as the name they
stand for. Two more checks depend on where the files are written, because the
names are ordinary elsewhere (``aux.c`` in a Linux tree): on Windows a name it
would change or open as a device is refused, and where case folds, two paths
that differ only in case are refused instead of one overwriting the other.
"""

from __future__ import annotations

import os
import re
import sys
import unicodedata
from collections.abc import Iterable
from pathlib import Path

from opentine.tools._dotgit import _HFS_IGNORABLE

CONTROL_DIRS = (".git", ".tine", ".hg", ".svn", ".bzr", "_darcs", ".jj", ".pijul")
CONTROL_PREFIXES = (
    (".github", "workflows"),
    (".gitlab",),
    (".circleci",),
    (".buildkite",),
    (".husky",),
)
CONTROL_FILES = (".gitlab-ci.yml", ".gitmodules", ".gitattributes", ".pre-commit-config.yaml")
#: Files and folders that run commands or grant permissions, at any depth.
AGENT_CONFIG = (
    *(".claude", ".claude.json", ".mcp.json", ".codex", ".gemini", ".qwen", ".opencode"),
    *("opencode.json", "opencode.jsonc", ".cursor", ".windsurf", ".cline", ".clinerules"),
    *(".roo", ".roomodes", ".continue", ".kiro", ".amazonq", ".augment", ".junie", ".trae"),
    *(".goose", ".pi", ".aider.conf.yml", ".agents", ".vscode", ".vscode-server", ".idea"),
    *(".zed", ".fleet", ".devcontainer", ".devcontainer.json", ".nvim.lua", ".nvimrc"),
    *(".exrc", ".vimrc", ".dir-locals.el", ".gdbinit", ".lldbinit"),
    *(".envrc", ".autoenv.zsh", ".mise.toml", "mise.toml", ".bashrc", ".bash_profile"),
    *(".bash_login", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".ssh"),
)
AGENT_SUFFIXES = (".code-workspace",)
_SHORT = re.compile(r"([^.~]{1,6})~(\d{1,6})(?:\.([^.]{0,3}))?")
_DEVICE = re.compile(r"(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9\u00b9\u00b2\u00b3])")


def windows_names() -> bool:
    """Whether files are written through Windows name rules."""
    return os.name == "nt"


def folds_case(root: Path) -> bool:
    """Whether *root*'s file system finds an entry under another case."""
    try:
        names = os.listdir(root)
    except OSError:
        names = []
    for name in names:
        other = name.swapcase()
        if other != name and other not in names:
            return os.path.lexists(Path(root) / other)
    return sys.platform in ("win32", "darwin")


def canonical(part: str) -> str:
    """The name a file system may open for *part*."""
    name = part.translate(_HFS_IGNORABLE).split(":", 1)[0].rstrip(". ")
    return unicodedata.normalize("NFC", name).casefold()


def _short_for(part: str, name: str) -> bool:
    """Whether *part* (canonical) can be the 8.3 short name of *name*."""
    match = _SHORT.fullmatch(part)
    if match is None:
        return False
    base, dot, ext = name.lstrip("._").rpartition(".")
    base, ext = (base.replace(".", ""), ext[:3]) if dot else (ext, "")
    stem, digits, given = match.group(1), match.group(2), match.group(3) or ""
    if given != ext:
        return False
    if stem == base[: min(6, 7 - len(digits))]:
        return True  # NAME~1; after a few collisions Windows keeps two letters and a hash
    return stem[:2] == base[:2] and re.fullmatch(r"[0-9a-f]{4}", stem[2:]) is not None


def _is(part: str, names: Iterable[str]) -> str:
    """The entry of *names* that *part* opens, or ``""``."""
    seen = canonical(part)
    return next((name for name in names if seen == name or _short_for(seen, name)), "")


def _control(parts: tuple[str, ...]) -> str:
    if any(_is(part, CONTROL_DIRS) for part in parts[:-1]):
        return "inside a version-control directory"
    if _is(parts[-1], CONTROL_DIRS):  # a ``.git`` file redirects to another gitdir
        return "a version-control control file"
    for prefix in CONTROL_PREFIXES:
        if len(parts) >= len(prefix) and all(_is(p, (n,)) for p, n in zip(parts, prefix)):
            return "inside a CI configuration directory"
    if len(parts) == 1 and _is(parts[0], CONTROL_FILES):
        return "a version-control or CI control file"
    return ""


def control_reason(root: Path, path: Path) -> str:
    """Why *path* is a version-control or CI control file ("" when it is not)."""
    return _control(path.relative_to(root).parts)


def agent_reason(parts: tuple[str, ...]) -> str:
    """Why a path is agent or editor configuration ("" when it is not)."""
    for part in parts:
        name = _is(part, AGENT_CONFIG)
        if not name and canonical(part).endswith(AGENT_SUFFIXES):
            name = part
        if name:
            return f"agent or editor configuration ({name}) can run commands or grant permissions"
    return ""


def unwritable(part: str) -> str:
    """Why Windows would not store *part* under that name ("" when it would)."""
    if ":" in part:
        return "names an NTFS stream or a drive"
    if part != part.rstrip(". "):
        return "ends in a dot or a space, which Windows drops"
    if _DEVICE.fullmatch(part.split(".", 1)[0].rstrip(" ").casefold()):
        return "is a Windows device name"
    if _SHORT.fullmatch(part.casefold()):
        return "may be the 8.3 short name of another file"
    return ""


def _fold(path: str) -> str:
    return unicodedata.normalize("NFC", path).casefold()


class PathGuard:
    """Refusals for the root-relative POSIX *paths* one rewind may write."""

    def __init__(
        self, root: Path, paths: Iterable[str], *, control: bool = False, agent: bool = False
    ) -> None:
        self.control, self.agent, self.windows = control, agent, windows_names()
        self._spelled: dict[str, set[str]] = {}
        if folds_case(root):
            for path in paths:
                parts = path.split("/")
                for end in range(1, len(parts) + 1):
                    prefix = "/".join(parts[:end])
                    self._spelled.setdefault(_fold(prefix), set()).add(prefix)

    def reason(self, path: str) -> str:
        """Why *path* is refused, naming the flag that allows it, or ``""``."""
        parts = tuple(path.split("/"))
        if (why := _control(parts)) and not self.control:
            return f"{why} (use --allow-control-dirs)"
        if (why := agent_reason(parts)) and not self.agent:
            return f"{why} (use --allow-agent-config)"
        for part in parts if self.windows else ():
            if why := unwritable(part):
                return f"{part!r} {why}"
        for end in range(1, len(parts) + 1) if self._spelled else ():
            prefix = "/".join(parts[:end])
            if others := self._spelled.get(_fold(prefix), set()) - {prefix}:
                return f"this file system reads {prefix!r} and {min(others)!r} as one path"
        return ""


__all__ = ["CONTROL_DIRS", "PathGuard", "agent_reason", "canonical", "control_reason",
           "folds_case", "unwritable", "windows_names"]  # fmt: skip
