"""Argument-level checks for allowlisted shell executables.

The allowlist names a program, not what it may be told to do: ``find -exec``,
``tar --to-command`` or ``sed e`` turn a harmless tool into an arbitrary
command runner, and an absolute or ``..`` path reaches outside the workspace.
Git has its own guard and is not checked here.
"""

from __future__ import annotations

import re
from pathlib import Path

# Programs whose whole purpose is to run another program.
_WRAPPERS = frozenset(
    {
        "bash", "busybox", "chroot", "dash", "doas", "env", "fish", "flock",
        "ionice", "ksh", "nice", "nohup", "script", "setsid", "sh", "stdbuf",
        "strace", "su", "sudo", "taskset", "time", "timeout", "watch", "xargs",
        "zsh",
    }
)  # fmt: skip

_DENIED: dict[str, tuple[str, ...]] = {
    "find": (
        "-exec", "-execdir", "-ok", "-okdir", "-delete",
        "-fprint", "-fprint0", "-fprintf", "-fls",
    ),
    "sed": ("-i", "--in-place"),
    "tar": (
        "--to-command", "--checkpoint-action", "--use-compress-program", "-I",
        "--rsh-command", "--rmt-command", "--info-script", "--new-volume-script",
        "-F",
    ),
    "rsync": ("-e", "--rsh", "--rsync-path"),
    "zip": ("-TT", "--unzip-command"),
    "sort": ("--compress-program",),
    "split": ("--filter",),
    "rg": ("--pre", "--hostname-bin"),
    "cpio": ("--rsh-command",),
}  # fmt: skip

# Short options whose value is text (a delimiter, a pattern), not a path.
_TEXT_OPTIONS = {
    "cut": "dbcf", "sort": "tk", "awk": "Fv", "gawk": "Fv", "join": "t", "paste": "d",
    "column": "s", "grep": "e", "egrep": "e", "fgrep": "e", "rg": "eg", "sed": "e", "tr": "",
    "date": "d", "diff": "I", "ls": "I", "tail": "n", "head": "n",
}  # fmt: skip

# The ``e``/``w``/``W``/``r``/``R`` commands and the ``s///e`` / ``s///w`` flags.
_SED_EXEC = re.compile(
    r"(^|[;\n{}])\s*[\d,$!~ ]*(/[^/]*/[\d,$!~ ]*)?[eRrWw]|s(.).*?\3.*?\3[^;\n}]*[ew]"
)


def _name(executable: str) -> str:
    name = Path(executable).name.lower()
    return name[:-4] if name.endswith(".exe") else name


def _matches(arg: str, option: str) -> bool:
    if arg == option or arg.startswith(option + "="):
        return True
    if option.startswith("--") and arg.startswith("--"):
        # getopt_long accepts any unambiguous prefix: ``--to-com=sh``.
        given = arg.split("=", 1)[0]
        return len(given) > 2 and option.startswith(given)
    if len(option) == 2 and arg.startswith("-") and not arg.startswith("--"):
        return option[1] in arg[1:]
    return False


def _escapes(value: str, root: Path, cwd: Path) -> bool:
    if value == "~" or value.startswith("~/"):
        return True
    path = Path(value)
    rooted = path.is_absolute() or bool(path.anchor)  # Windows: "/etc/x" is rooted, not absolute
    try:
        if not (rooted or ".." in path.parts or (cwd / path).is_symlink()):
            return False
        (cwd / path).resolve().relative_to(root)
    except (OSError, ValueError):
        return True
    return False


def _attached(name: str, arg: str) -> str:
    """The part of a short option cluster that may be a path (``-o../f``, ``-xCdir``)."""
    text = _TEXT_OPTIONS.get(name, "")
    for index, letter in enumerate(arg[1:], start=1):
        if letter in text:
            return ""
        if arg[index + 1 :].startswith(("/", "~", "..", "./", "\\")):
            return arg[index + 1 :]
    return ""


def _sed_script(arg: str) -> str | None:
    if not arg.startswith("-"):
        return arg
    if arg.startswith("--e") and "=" in arg:  # --expression=SCRIPT, abbreviated
        return arg.split("=", 1)[1]
    if not arg.startswith("--") and "e" in arg:  # -ne SCRIPT attached as -neSCRIPT
        return arg[arg.index("e") + 1 :] or None
    return None


def refusal(parts: list[str], *, root: Path, cwd: Path) -> str | None:
    """Why ``parts`` may not run, or ``None`` when its arguments are acceptable."""
    name = _name(parts[0])
    if name in _WRAPPERS:
        return f"'{parts[0]}' runs other programs and is refused"
    denied = _DENIED.get(name, ())
    args = list(parts[1:])
    if name == "tar" and args and not args[0].startswith("-"):
        args[0] = "-" + args[0]  # old-style option cluster: ``tar cIf prog``
    for arg in args:
        option = next((opt for opt in denied if _matches(arg, opt)), None)
        if option:
            return f"'{parts[0]} {option}' is refused"
        script = _sed_script(arg) if name == "sed" else None
        if script and _SED_EXEC.search(script):
            return f"sed script {arg!r} executes or writes files and is refused"
        flagged = arg.startswith("-")
        if flagged and not arg.startswith("--"):
            value = _attached(name, arg) or arg.partition("=")[2]
        else:
            value = arg.partition("=")[2] if flagged else arg
        if not value:
            continue
        if _escapes(value, root, cwd):
            return f"argument {arg!r} escapes shell policy root {root}"
    return None
