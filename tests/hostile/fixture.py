"""One repository whose stored text is hostile, plus a valid file of each common kind."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from tests.hostile.text import ESC, SECRETS

#: The fixture is a git checkout, so a test that builds it skips without git.
HAS_GIT = shutil.which("git") is not None
SETUP = """
key generate -o ed.key --unencrypted
remote add origin http://127.0.0.1:9/r
eval score heads/main --evaluator e{ESC} --score a=1
trust attest heads/main --signer s{ESC} --claim {CLAIM} --ed25519-key-file ed.key
feedback add heads/main --rating 1 --note {ESC} --key-file ed.key
repo tag v1 heads/main
repo pack -o all.pack
share bundle create b.bundle heads/main
memory add topic text --key-file ed.key
prompt push p1 --template hi-{ESC} --key-file ed.key
merge-queue init q --target heads/main
task add t1 --title {ESC}
review create r1 --title title --key-file ed.key
"""


def tine(argv: list[str]) -> tuple[int, str]:
    """One in-process command: its exit status and what it said on stderr."""
    from opentine import cli

    err = io.StringIO()
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            cli.main(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else int(exc.code is not None), err.getvalue()
    return 0, err.getvalue()


def _git(*argv: str) -> None:
    who = ["-c", "user.email=a@example.com", "-c", "user.name=t"]
    subprocess.run(["git", *who, *argv], check=True, capture_output=True, stdin=subprocess.DEVNULL)


def _run(index: int, noise: str):
    from opentine import Run, RunStatus, StepKind

    run = Run(id=f"hostile{index}", model_info=f"m{noise}", user_prompt=f"p{noise}")
    run.tags = [f"t{noise}"]
    run.manifest.update(
        {"kind": f"k{noise}", "agent": f"a{noise}", "harness": f"h{noise}", "note": noise,
         "model": {"name": f"n{noise}"}})  # fmt: skip
    said = {"text": f"out{noise}"}
    run.add_step(StepKind.model, {"text": f"in{index}{noise}"}, said, model_info=f"m{noise}")
    for name in ("Bash", "Edit", f"tool{noise}"):
        arguments = {"command": f"rm {noise}", "file_path": f"src/{noise}.py", f"k{noise}": noise}
        answer = {"result": f"res{noise}", "error": f"err{noise}"}
        run.add_step(StepKind.tool, {"name": name, "arguments": arguments}, answer)
    run.status = RunStatus.completed
    return run


def build(w: Path, noise: str = ESC) -> dict[str, str]:
    """Write the fixture to *w* (the working directory is left there); its useful ids.

    *noise* is in every stored text.
    """
    from opentine.repository import Repo

    w.mkdir(parents=True)
    os.chdir(w)
    _git("init", "-q", ".")
    Path("code.py").write_text("hi\n")
    _git("add", ".")
    _git("commit", "-qm", "init")
    store = Repo.init(w)
    Path(".tine_runs").mkdir()
    ids = []
    for index, ref in enumerate(("heads/main", "heads/other")):
        run = _run(index, noise)
        run.save(w / f"run{index}.tine")
        run.save(w / ".tine_runs" / f"hostile{index}.tine")
        ids.append(str(store.put_run(run, ref=ref).run_id))
    Path("hmac.key").write_text(SECRETS["hmac"])
    Path("token").write_text(SECRETS["token"])
    os.chmod("hmac.key", 0o600)
    os.chmod("token", 0o600)
    rows = ({"id": f"c{i}", "input": f"q{noise}", "expected": "4"} for i in range(4))
    Path("data.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    Path("outputs.json").write_text(json.dumps({f"c{i}": f"4{noise}" for i in range(4)}))
    Path("obj.json").write_text(
        json.dumps({"schema": f"x{noise}", "name": noise, "items": [noise]})
    )
    Path("script.py").write_text("print('x')\n")
    Path("folder").mkdir()
    (Path("folder") / f"f{noise.replace('/', '')}.txt").write_text(noise)
    words = {"ESC": noise, "CLAIM": json.dumps({"note": noise})}
    for line in SETUP.strip().split("\n"):
        argv = [w.format_map(words) for w in line.split(" ")]
        code, said = tine(argv)
        if code:
            raise RuntimeError(f"the fixture's own {line!r} failed: {said[-300:]!r}")
    events = re.findall(r"event:sha256:[0-9a-f]{64}", json.dumps(store.get(ids[0]), default=str))
    return {
        "run": ids[0],
        "event": events[0],
        "edkey": Path("ed.key").read_text().strip(),
        "pub": Path("ed.key.pub").read_text().strip(),
    }
