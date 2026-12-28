"""Hostile input: a seeded sample of the harness, and proof that it sees each fault.

The nightly soak runs every case (``.github/workflows/nightly-soak.yml``).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.hostile.fixture import HAS_GIT

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(os.name != "posix", reason="each case is a forked child")

PLANTED = """
import json, os, sys, tempfile
from pathlib import Path
from opentine import cli
from tests.hostile.cases import Case
from tests.hostile.runner import Runner
from tests.hostile.text import SECRETS

def bad(argv):
    if argv[0] == "escape":
        print("\\x1b]52;c;eA==\\x07")
    elif argv[0] == "write":
        Path("../outside/new").write_text("x")
    elif argv[0] == "secret":
        print(os.environ["FAKE_TOKEN"], file=sys.stderr)
    elif argv[0] == "raise":
        raise TypeError("no")
    elif argv[0] == "swallowed":
        from opentine.commands import errors
        try:
            [][1]
        except IndexError as exc:
            errors.classify(exc)
            raise SystemExit(1)
    elif argv[0] == "status":
        raise SystemExit(9)
    elif argv[0] == "network":
        import socket
        socket.create_connection(("192.0.2.1", 80))
    print("text")

cli.main = bad
with tempfile.TemporaryDirectory() as folder:
    work = Path(folder).resolve()
    (work / "tree").mkdir()
    run = Runner(work, {})
    names = ["fine", "escape", "write", "secret", "raise", "swallowed", "status", "network"]
    cases = [Case("tine x", n, [n]) for n in names] + [Case("tine x", "json", ["json", "--json"])]
    print(json.dumps({c.kind: run.run(c, work / "tree") for c in cases}))
"""


def _python(*argv: str, timeout: int = 1500) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *argv], cwd=ROOT, capture_output=True, text=True,
                          stdin=subprocess.DEVNULL, timeout=timeout)  # fmt: skip


@pytest.mark.skipif(not HAS_GIT, reason="git is not installed")
@pytest.mark.parametrize("part", range(3))
def test_a_seeded_sample_of_every_command_is_clean(part, tmp_path):
    seed = os.environ.get("OPENTINE_HOSTILE_SEED", "1")
    done = _python("-m", "tests.hostile", "--sample", "100", "--seed", seed,
                   "--shard", f"{part}/3", "--work", str(tmp_path))  # fmt: skip
    assert done.returncode == 0, (done.stdout + done.stderr)[-6000:]
    assert f"hostile: 100 cases, 0 flagged (seed {seed})" in done.stdout


def test_each_kind_of_fault_is_flagged():
    done = _python("-c", PLANTED)
    assert done.returncode == 0, done.stderr
    results = {k: [f.partition(":")[0] for f in v["flags"]]
               for k, v in json.loads(done.stdout).items()}  # fmt: skip
    assert results == {
        "fine": [], "escape": ["TERMINAL"], "write": ["OUTSIDE"], "secret": ["SECRET"],
        "raise": ["TRACEBACK"], "swallowed": ["CRASH"], "status": ["EXIT"],
        "network": ["TRACEBACK"], "json": ["NOTJSON"],
    }  # fmt: skip


def test_a_command_that_had_to_be_stopped_hung_unless_it_is_a_server():
    from tests.hostile.verdict import flags

    assert flags(["x"], None, "", "", "") == ["HANG"]
    assert flags(["serve"], None, "", "", "", server=True) == []


def test_the_sample_is_the_seeds_and_leaves_servers_to_the_full_run():
    from tests._cli_paths import leaves
    from tests.hostile import cases

    ids = dict.fromkeys(("run", "event", "pub", "edkey"), "x")
    every = cases.every(leaves(), ids)
    assert {c.prog for c in every} == set(leaves())
    first = [c.id for c in cases.sample(every, 50, 1)]
    assert first == [c.id for c in cases.sample(every[::-1], 50, 1)]
    assert first != [c.id for c in cases.sample(every, 50, 2)]
    assert not any(c.server for c in cases.sample(every, len(every), 1))
    shards = [cases.shard(every, i, 4) for i in range(4)]
    assert sorted(c.id for part in shards for c in part) == sorted(c.id for c in every)
