"""Every ``tine ...`` example in README.md and docs/*.md must parse (0.16 "Simplify").

Extraction rules (kept explicit so a failure is easy to read):

* Only lines inside fenced code blocks (````` ``` `````) are considered.
* A leading ``$ `` prompt and leading ``VAR=value`` environment assignments are dropped;
  the line must then start with the word ``tine``.
* Backslash line continuations are joined.
* A shell comment (`` #`` outside quotes) ends the command, and so does a run of two or
  more spaces (the description column of a ``command   what it does`` listing).
* For a pipeline / list (``|``, ``&&``, ``||``, ``;``) or a redirect (``>``, ``<``, ``2>``),
  only the first ``tine`` command is checked, up to that operator.
* ``<PLACEHOLDER>`` words and ``$VAR`` words are replaced by a dummy value. Synopsis
  notation is reduced to its required form: `` [optional]`` groups are dropped, an
  unspaced ``a|b`` word or a ``(a | b)`` group keeps its first alternative, and `` / ``
  ends the command.
  Lines containing ``...`` (an elided example) are skipped.
* ``KNOWN_NON_PARSING`` lists exact examples that are intentionally not parseable
  (e.g. showing an error). Keep it small and say why for each.

Each example goes through :func:`opentine.cli.parse`, the same alias/group expansion
and argparse parse ``tine`` itself runs, without dispatching anything.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from opentine.cli import parse

ROOT = Path(__file__).resolve().parent.parent
DOCS = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]

# Exact (normalised) commands that are documented on purpose but do not parse.
KNOWN_NON_PARSING: dict[str, str] = {}

_ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=\S*$")
_PLACEHOLDER = re.compile(r"<[^<>\s]+>")
_CHOICE = re.compile(r"\(([^()|]*?)\s*\|[^()]*\)")
_OPTIONAL = re.compile(r"\s\[[^\[\]]*\]")
_STOP = {"|", "||", "&&", ";", "&", ">", ">>", "<", "2>", "2>&1", "1>", "&>"}


def _tokens(line: str) -> list[str] | None:
    line = _PLACEHOLDER.sub("x", line)  # <run>, <run|agt_ref> -> x
    line = re.split(r"\s/\s", line)[0]  # `tine reflog [ref] / tine reset ...` listings
    line = _CHOICE.sub(r"\1", line)  # `(--claim JSON | --claim-file PATH)` -> first
    while _OPTIONAL.search(line):  # synopsis `[--json]`: check the required form
        line = _OPTIONAL.sub("", line)
    try:
        words = shlex.split(line, comments=True)
    except ValueError:
        return None
    while words and _ENV.match(words[0]):
        words.pop(0)
    if not words or words[0] != "tine":
        return None
    out: list[str] = []
    for w in words[1:]:
        if w in _STOP or re.match(r"\d?>|&>|<", w):
            break
        if w.startswith("$"):
            w = "x"
        elif "|" in w and not w.startswith(("{", "-")) and " " not in w:
            w = w.split("|")[0]  # synopsis alternatives: `status|stop|cost`
        out.append(w)
    return out


def _examples() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for doc in DOCS:
        fenced = False
        pending = ""
        for n, raw in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            if raw.lstrip().startswith("```"):
                fenced, pending = not fenced, ""
                continue
            if not fenced:
                continue
            line = pending + re.split(r"\s{2,}", raw.strip())[0]
            if line.endswith("\\"):
                pending = line[:-1] + " "
                continue
            pending = ""
            if line.startswith("$ "):
                line = line[2:]
            if "..." in line or "…" in line:
                continue
            if "tine" not in line.split("#")[0].split():
                continue
            found.append((f"{doc.relative_to(ROOT)}:{n}", line))
    return found


EXAMPLES = _examples()


def test_examples_were_found():
    assert len(EXAMPLES) > 50


@pytest.mark.parametrize(("where", "line"), EXAMPLES, ids=[w for w, _ in EXAMPLES])
def test_doc_example_parses(where, line):
    argv = _tokens(line)
    if argv is None:
        pytest.skip("not a plain tine command")
    if " ".join(argv) in KNOWN_NON_PARSING:
        pytest.skip(KNOWN_NON_PARSING[" ".join(argv)])
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            parse(argv)
    except SystemExit as exc:
        if exc.code not in (0, None):  # --help / --version exit 0
            pytest.fail(f"{where}: `tine {' '.join(argv)}` does not parse:\n{err.getvalue()}")


# ---------------------------------------------------------------------------
# 0.99.14 (DOC-9): docs/GETTING_STARTED.md is executed, not only parsed.
#
# Every ```bash line runs in order, offline, in tmp_path, and its exit status is
# asserted. ``cd``, ``mkdir``, ``cp`` and ``python examples/...`` are carried out
# by the test so it runs the same on Windows. A line that needs a provider key,
# a network or a value only known after a real run is skipped with its reason.

GUIDE = ROOT / "docs" / "GETTING_STARTED.md"
CLI = [sys.executable, "-c", "from opentine.cli import main; main()"]

_SKIPPED: dict[str, str] = {
    "pip install opentine": "installs from the network",
    'pip install "opentine[anthropic]"': "installs from the network",
    "export ANTHROPIC_API_KEY=sk-ant-...": "provider key",
    'tine run --model anthropic --prompt "Explain what a content-addressed object is"':
        "calls a provider",
    'tine run --model openai:gpt-6.1-sol --prompt "Explain the current branch" --save first.tine':
        "calls a provider",
    "tine export first.tine --endpoint http://127.0.0.1:4318 --service-name my-agent":
        "needs a collector",
    "tine export first.tine --endpoint https://collector.example/v1/traces": "needs the network",
    "tine trust promote <run-oid> --name production --expected-old <current-oid> --repo .":
        "synopsis of an update",
}  # fmt: skip
GUIDE_SKIPS = {shlex.join(shlex.split(line)): why for line, why in _SKIPPED.items()}

#: Lines whose documented exit status is not 0.
GUIDE_EXIT: dict[str, int] = {
    "tine diff first.tine retry.tine --exit-code": 1,
    "tine repo diff heads/main experiments/terse --repo . --exit-code": 1,
}  # each a shlex.join form

#: Listings that exit 0 with no hits: the documented line must find the run.
GUIDE_FINDS: dict[str, str] = {
    'tine log --search "tag:prod status:completed"': r"completed\s.*\sprod\s",
    'tine repo search "CI workflow" --repo .': r"\b[1-9][0-9]* run\(s\) matching",
}
GUIDE_FINDS = {shlex.join(shlex.split(line)): want for line, want in GUIDE_FINDS.items()}


def _guide_lines() -> list[str]:
    lines, fenced, pending = [], False, ""
    for raw in GUIDE.read_text(encoding="utf-8").splitlines():
        if raw.lstrip().startswith("```"):
            fenced = raw.strip() == "```bash" if not fenced else False
            continue
        if not fenced:
            continue
        line = pending + raw.strip()
        if line.endswith("\\"):
            pending = line[:-1].rstrip() + " "
            continue
        pending = ""
        words = shlex.split(line, comments=True)
        if words:
            lines.append(shlex.join(words))
    return lines


def _fill(words: list[str], cwd: Path, seen: dict[str, str]) -> list[str]:
    out = []
    for word in words:
        if word == "event:sha256:...":
            word = seen["event"]
        elif "<run-id>" in word:
            (indexed,) = (cwd / ".tine_runs").glob("*.tine")
            word = word.replace("<run-id>", indexed.stem)
        elif word == "python":
            word = sys.executable
        out.append(word)
    return out


def test_getting_started_runs_offline(tmp_path):
    env = {**os.environ, "TMPDIR": str(tmp_path), "TEMP": str(tmp_path), "TMP": str(tmp_path)}
    env["OPENTINE_KEY_PASSPHRASE"] = "docs-test"
    for name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OTEL_EXPORTER_OTLP_ENDPOINT"):
        env.pop(name, None)
    cwd, seen, used, found = tmp_path, {}, set(), set()
    for line in _guide_lines():
        if line in GUIDE_SKIPS:
            used.add(line)
            continue
        for part in line.split(" '&&' "):
            words = shlex.split(part)
            if words[0] == "mkdir":
                (cwd / words[1]).mkdir()
            elif words[0] == "cd":
                cwd = (cwd / words[1]).resolve()
            elif words[0] == "cp":
                shutil.copyfile(cwd / words[1], cwd / words[2])
            else:
                if words[0] == "python":
                    argv = [sys.executable, str(ROOT / words[1]), *words[2:]]
                else:
                    assert words[0] == "tine", f"{GUIDE.name}: no way to run `{part}`"
                    argv = CLI + _fill(words[1:], cwd, seen)
                done = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True,
                                      encoding="utf-8", stdin=subprocess.DEVNULL)  # fmt: skip
                expected = GUIDE_EXIT.get(part, 0)
                assert done.returncode == expected, (
                    f"{GUIDE.name}: `{part}` exited {done.returncode}, expected {expected}\n"
                    f"{done.stdout[-2000:]}\n{done.stderr[-2000:]}"
                )
                if part in GUIDE_FINDS:
                    found.add(part)
                    assert re.search(GUIDE_FINDS[part], done.stdout), (
                        f"{GUIDE.name}: `{part}` found nothing\n{done.stdout[-2000:]}"
                    )
                if words[1:3] == ["repo", "log"] and "--json" in words:
                    entries = json.loads(done.stdout)["entries"]
                    seen["event"] = next(e["oid"] for e in entries if e["kind"] == "tool")
    assert used == set(GUIDE_SKIPS), "a skip no longer matches a line of the guide"
    assert found == set(GUIDE_FINDS), "a listing check no longer matches a line of the guide"
