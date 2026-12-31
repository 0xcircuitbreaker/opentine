"""Every direct file write in the package is listed here, with why it is safe.

A write under ``.tine`` must go through :mod:`opentine._safe_write` (or a writer built on
it: ``atomic_bytes``, ``atomic_write_text``, ``atomic_write_bytes``). This finds the calls
that open, create or replace a file themselves. A new one belongs in the helper; list it
only when its path cannot lie in a repository or has just been confined.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "opentine"
OS_CALLS = {"mkdir", "makedirs", "replace", "rename", "link", "symlink"}
COPIES = {"copyfile", "copy", "copy2", "copytree", "move"}
WRITING = set("wax+")

HELPER = "the helper itself, or a writer that confines its path first"
CONFINED = "the path comes from internal_path or confine"
SCRATCH = "a fresh temporary folder"
OUTPUT = "a new folder the user named for the output"
WORKTREE = "the worktree, walked without following links"
MEMORY = "an in-memory or read-only database"
USER = "a file the user named or their own settings, outside any repository"
READ = "opened for reading; the flags are in a variable"
#: ``{file: (number of direct writes, why they are safe)}``
ALLOWED: dict[str, tuple[int, str]] = {
    "_actions_db.py": (1, MEMORY),
    "_actions_trust.py": (2, "the user's settings folder; the index is opened with nofollow"),
    "_audit_kit.py": (3, OUTPUT),
    "_audit_kit_ae.py": (1, OUTPUT),
    "_audit_kit_parts.py": (5, OUTPUT),
    "_canary_scan.py": (1, MEMORY),
    "_canon.py": (2, HELPER),
    "_codec_io.py": (2, HELPER),
    "_doctor_tar.py": (1, "an archive written to an open file"),
    "_evidence_export.py": (3, OUTPUT),
    "_evolve_formats.py": (1, MEMORY),
    "_export_write.py": (2, CONFINED),
    "_fuzz_targets.py": (2, SCRATCH),
    "_holdout.py": (1, CONFINED),
    "_hook_journal.py": (1, CONFINED),
    "_hook_protocol.py": (1, CONFINED),
    "_key_rotate.py": (2, USER),
    "_lineage_index.py": (1, CONFINED),
    "_memory_index.py": (1, CONFINED),
    "_owner_write.py": (1, CONFINED),
    "_private_file.py": (2, CONFINED),
    "_rewind_write.py": (9, WORKTREE),
    "_safe_write.py": (5, HELPER),
    "_scorer_isolated.py": (1, SCRATCH),
    "_signer_ssh.py": (1, "the ssh agent's pipe"),
    "_snapshot.py": (1, READ),
    "_trace.py": (1, USER),
    "_transcript_index.py": (1, CONFINED),
    "_trust_policy.py": (1, READ),
    "_worktree.py": (1, CONFINED),
    "commands/eval_plan.py": (1, CONFINED),
    "commands/hook_agents.py": (1, USER),
    "commands/migrate_v4.py": (1, USER),
    "commands/verify_replay.py": (1, CONFINED),
    "fleet/_runner.py": (1, CONFINED),
    "query/index.py": (2, CONFINED),
    "query/sql.py": (1, MEMORY),
    "repository/_link_cache.py": (1, MEMORY),
    "repository/_lockfile.py": (4, CONFINED),
    "repository/_pack_dicts.py": (1, CONFINED),
    "repository/_paths.py": (2, CONFINED),
    "repository/_prune_quarantine.py": (4, CONFINED),
    "repository/_reap.py": (2, CONFINED),
    "repository/_ref_store.py": (1, CONFINED),
    "repository/_ref_txn.py": (2, CONFINED),
    "repository/_reflog.py": (2, CONFINED),
    "repository/_reflog_expire.py": (1, CONFINED),
    "repository/_search_index.py": (1, MEMORY),
    "repository/_shallow.py": (1, CONFINED),
    "repository/_tlog_note.py": (1, CONFINED),
    "repository/_winretry.py": (2, CONFINED),
    "repository/_write_batch.py": (1, CONFINED),
    "tools/_fs_open.py": (4, WORKTREE),
    "tools/python.py": (1, SCRATCH),
}


def _mode(call: ast.Call, index: int) -> str:
    value = next((k.value for k in call.keywords if k.arg == "mode"), None)
    if value is None and len(call.args) > index:
        value = call.args[index]
    return value.value if isinstance(value, ast.Constant) and isinstance(value.value, str) else ""


def direct_write(call: ast.Call) -> bool:
    """Whether *call* writes to a path without the helper."""
    func = call.func
    if isinstance(func, ast.Name):
        return func.id == "open" and bool(WRITING & set(_mode(call, 1)))
    if not isinstance(func, ast.Attribute):
        return False
    owner = func.value.id if isinstance(func.value, ast.Name) else ""
    if owner == "_safe_write":
        return False
    if owner == "os":
        flags = ast.unparse(call.args[1]) if len(call.args) > 1 else ""
        return func.attr in OS_CALLS or (func.attr == "open" and "O_CREAT" in flags.replace(
            "flags", "O_CREAT"))  # fmt: skip
    if owner == "sqlite3":
        return func.attr == "connect" and "mode=ro" not in ast.unparse(call)
    if owner == "shutil":
        return func.attr in COPIES
    if owner == "tempfile":
        return any(k.arg == "dir" for k in call.keywords)
    if func.attr in ("write_bytes", "write_text", "mkdir", "touch", "symlink_to", "hardlink_to"):
        return True
    return func.attr == "open" and bool(WRITING & set(_mode(call, 0)))


def direct_writes(source: str) -> list[int]:
    calls = [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Call)]
    return sorted(call.lineno for call in calls if direct_write(call))


def found() -> dict[str, list[int]]:
    out = {}
    for path in sorted(ROOT.rglob("*.py")):
        if path.relative_to(ROOT).parts[0] == "remote":
            continue  # the server's own data folder, which no client can put a link in
        lines = direct_writes(path.read_text(encoding="utf-8"))
        if lines:
            out[path.relative_to(ROOT).as_posix()] = lines
    return out


def test_every_direct_write_is_listed():
    now = found()
    new = {f: lines for f, lines in now.items() if len(lines) > ALLOWED.get(f, (0, ""))[0]}
    assert not new, f"write these through opentine._safe_write: {new}"
    gone = {f: n for f, (n, _) in ALLOWED.items() if len(now.get(f, [])) != n}
    assert not gone, f"ALLOWED names writes that are gone: {gone}"


def test_the_check_sees_each_kind_of_write():
    bad = """
path.write_text(x)
(folder / "a").write_bytes(x)
open(path, "w")
open(path, mode="ab")
path.open("r+")
os.open(path, os.O_CREAT | os.O_WRONLY)
os.open(path, flags, 0o600)
os.replace(a, b)
sqlite3.connect(path)
path.parent.mkdir(parents=True)
shutil.copyfile(a, b)
tempfile.mkstemp(dir=folder)
"""
    assert len(direct_writes(bad)) == 12
    good = """
_safe_write.write_text(path, x)
open(path)
open(path, "rb")
os.open(path, os.O_RDONLY)
sqlite3.connect(f"file:{path}?mode=ro", uri=True)
text.replace(a, b)
tempfile.mkdtemp()
"""
    assert direct_writes(good) == []


if __name__ == "__main__":
    for name, lines in found().items():
        print(f"{name}: {lines}")
