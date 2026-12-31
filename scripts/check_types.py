"""Fail CI on a type error that scripts/mypy-baseline.txt does not list, or on a stale list.

mypy runs once per target platform (``[tool.mypy]`` in pyproject.toml). An error is
one source position, whichever platforms report it. The baseline names it by file,
message and code, without the line number, so unrelated edits do not move it; the
same line twice means two such errors. ``--update`` drops the entries that are fixed
and never adds one: a new error has to be fixed, not listed.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "scripts" / "mypy-baseline.txt"
PLATFORMS = ("linux", "darwin", "win32")
#: Checked with strict flags and clean: the baseline may hold no entry for these.
CLEAN = ("opentine/promotion/", "opentine/repository/", "opentine/schemas/")
_ERROR = re.compile(r"^([^:\n]+):(\d+): error: (.+)$", re.MULTILINE)
_WINDOWS_PATH = re.compile(r"^[^:\n]+(?=:\d+: )", re.MULTILINE)
_LINE_REF = re.compile(r"\bon line \d+")


def _posix(text: str) -> str:
    """mypy's output with ``/`` in its paths, as on Linux (a Windows checkout prints ``\\``)."""
    return _WINDOWS_PATH.sub(lambda match: match[0].replace("\\", "/"), text)


def parse(outputs: list[str]) -> Counter[str]:
    """The distinct errors of the *outputs* of several mypy runs, as baseline lines."""
    found = {match.groups() for text in outputs for match in _ERROR.finditer(_posix(text))}
    return Counter(
        f"{path}: {_LINE_REF.sub('on line N', message.strip())}" for path, _, message in found
    )


def compare(errors: Counter[str], listed: Counter[str]) -> tuple[list[str], list[str]]:
    """``(new errors, fixed entries still listed)``."""
    return sorted((errors - listed).elements()), sorted((listed - errors).elements())


def run_mypy() -> list[str]:
    command = [sys.executable, "-m", "mypy", "--no-error-summary", "--no-pretty"]
    processes = [
        subprocess.Popen(
            [*command, "--platform", name, "--cache-dir", f".mypy_cache/{name}"],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        for name in PLATFORMS
    ]
    outputs = [process.communicate()[0] for process in processes]
    for name, process, text in zip(PLATFORMS, processes, outputs, strict=True):
        if process.returncode not in (0, 1):  # 2: mypy itself failed, so it proves nothing
            raise SystemExit(f"mypy --platform {name} exited {process.returncode}\n{text}")
    return outputs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--update", action="store_true", help="drop the fixed entries")
    update = parser.parse_args(argv).update
    listed = Counter(BASELINE.read_text("utf-8").splitlines())
    new, fixed = compare(parse(run_mypy()), listed)
    barred = sorted(line for line in listed if line.startswith(CLEAN))
    if fixed and update:
        kept = sorted((listed - Counter(fixed)).elements())
        BASELINE.write_bytes("".join(f"{line}\n" for line in kept).encode("utf-8"))
        print(f"dropped {len(fixed)} fixed entries from {BASELINE.name}")
        fixed = []
    for title, lines in (
        ("type errors that are not in the baseline; fix them", new),
        ("baseline entries that are fixed; run scripts/check_types.py --update", fixed),
        ("baseline entries in a package that must stay clean", barred),
    ):
        if lines:
            print(f"{len(lines)} {title}:", *lines, sep="\n  ", file=sys.stderr)
    if new or fixed or barred:
        return 1
    print(f"types passed on {', '.join(PLATFORMS)}: no error outside the baseline")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
