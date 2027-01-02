"""Argument-level checks for allowlisted shell executables.

The allowlist names a program, not what it may be told to do: ``find -exec``,
``tar --to-command`` or ``sed e`` turn a harmless tool into an arbitrary
command runner, and an absolute or ``..`` path reaches outside the workspace.
Git has its own guard and is not checked here.
"""

from __future__ import annotations

import re
from pathlib import Path

from opentine.tools._sed_script import file_names, touches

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
    "sed": ("-i", "--in-place", "--file"),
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

# Short options whose value is a path, so what follows them is that value and no more letters.
_PATH_OPTIONS = {
    "cp": "t", "date": "fr", "egrep": "f", "fgrep": "f", "grep": "f", "install": "t",
    "ln": "t", "mv": "t", "rg": "f", "sed": "f", "sort": "oT", "tar": "CTXf",
}  # fmt: skip

# The ``e``/``w``/``W``/``r``/``R`` commands and the ``s///e`` / ``s///w`` flags.
_SED_EXEC = re.compile(
    r"(^|[;\n{}])\s*[\d,$!~ ]*(/[^/]*/[\d,$!~ ]*)?[eRrWw]|s(.).*?\3.*?\3[^;\n}]*[ew]"
)

# ``dd of=FILE``, ``make PREFIX=DIR``: a path named by an operand.
_ASSIGNED = re.compile(r"[A-Za-z_][\w.-]*=(.*)", re.DOTALL)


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


def _through_link(cwd: Path, path: Path) -> bool:
    """Whether any part of *path* is a link: a file below it need not exist yet."""
    return any((cwd / part).is_symlink() for part in (path, *path.parents))


def _escapes(value: str, root: Path, cwd: Path) -> bool:
    if value == "~" or value.startswith("~/"):
        return True
    path = Path(value)
    rooted = path.is_absolute() or bool(path.anchor)  # Windows: "/etc/x" is rooted, not absolute
    try:
        if not (rooted or ".." in path.parts or _through_link(cwd, path)):
            return False
        (cwd / path).resolve().relative_to(root)
    except (OSError, ValueError):
        return True
    return False


def _attached(name: str, arg: str) -> list[str]:
    """The parts of a short option cluster that may be paths (``-o../f``, ``-xCdir``)."""
    text, path = _TEXT_OPTIONS.get(name, ""), _PATH_OPTIONS.get(name, "")
    found = []
    for index, letter in enumerate(arg[1:], start=1):
        if letter in text or not letter.isalnum():
            break
        found.append(arg[index + 1 :])
        if letter in path:
            break
    return [part for part in found if part]


def _paths(name: str, arg: str) -> list[str]:
    """What *arg* may name as a path: itself, an option's value, ``if=FILE``."""
    if arg.startswith("--"):
        values = [arg.partition("=")[2]]
    elif arg.startswith("-"):
        values = _attached(name, arg)
    else:
        values = [arg]
    return [*values, *(m[1] for v in values if (m := _ASSIGNED.fullmatch(v)))]


def _sed_script(arg: str) -> str | None:
    if not arg.startswith("-"):
        return arg
    if arg.startswith("--e") and "=" in arg:  # --expression=SCRIPT, abbreviated
        return arg.split("=", 1)[1]
    if not arg.startswith("--") and "e" in arg:  # -ne SCRIPT attached as -neSCRIPT
        return arg[arg.index("e") + 1 :] or None
    return None


def _sed_operands(args: list[str]) -> set[int]:
    """Where in *args* file names stand: every operand after the script.

    The script is an ``-e`` value, else the first operand.
    """
    found, given, value = [], False, False
    for index, arg in enumerate(args):
        if value:
            value = False
        elif arg.startswith("-") and arg != "-":
            if re.match(r"-[^-efl]*e|--e", arg):
                given = True
                value = _sed_script(arg) is None  # ``-e SCRIPT``: the next argument
        else:
            found.append(index)
    return set(found if given else found[1:])


def _cluster_option(name: str, arg: str) -> str | None:
    """A refused option inside a group of short ones, where ``_DENIED`` cannot name it."""
    if arg.startswith("--") or not arg.startswith("-"):
        return None
    if name == "zip" and "TT" in arg:  # ``-TT./prog``, ``-qTT``: the test command
        return "-TT"
    if name == "sed":
        found = re.match(r"-[^efl]*f", arg)  # a script file is never read here
        return "-f" if found else None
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
    files = _sed_operands(args) if name == "sed" else set()
    plain = file_names(args) if name == "sed" else set()
    for index, arg in enumerate(args):
        option = next((opt for opt in denied if _matches(arg, opt)), None)
        if option:
            return f"'{parts[0]} {option}' is refused"
        script = _sed_script(arg) if name == "sed" and index not in plain else None
        if script and (_SED_EXEC.search(script) or touches(script, exact=index in files)):
            return f"sed script {arg!r} executes or writes files and is refused"
        if any(_escapes(value, root, cwd) for value in _paths(name, arg) if value):
            return f"argument {arg!r} escapes shell policy root {root}"
        if option := _cluster_option(name, arg):
            return f"'{parts[0]} {option}' is refused"
    return None
