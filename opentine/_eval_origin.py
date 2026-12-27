"""Whether a scored output came from the run it names.

A run stored in the repository answers for itself: the output must be a value the
run recorded, everything nested in one and JSON held in a string included.

* ``exact``: a step returned it;
* ``contained``: its text stands as a whole word, phrase or number inside a returned
  text (an answer cut out of a longer reply). The weaker finding: a one-word output
  such as ``yes`` is in many runs, and "not Paris" contains ``Paris``. A match that
  holds only after redaction, or for an empty output, is one too;
* ``tool_input``: only a tool call was given it (an answer submitted through a tool);
* a mismatch otherwise. A run that is not stored here cannot be checked: its outputs
  are ``unchecked``.

The result records how many of each a run got. The check is per run, not per item: a
run that answers several items does not say which answer belongs to which.
"""

from __future__ import annotations

import json
import re
from typing import Any

from opentine.kernel import KernelError, canonical_json

CODE = "eval.run-mismatch"
MAX_DEPTH = 40
MAX_SHOWN = 5
FOUND = ("exact", "contained", "tool_input")
_NUMBER_BEFORE = r"(?:\d[.,\u00a0\u202f]|(?:^|[^\w.])\.|(?:^|[^\w)\]])[-\u2212])\Z"
_NUMBER_AFTER = r"\.(?!0+(?!\d))\d|[,\u00a0\u202f]\d|[eE][-+]\d"  # 42 is in "42.0"


class RunMismatch(Exception):
    """An output the run it names did not produce; ``refusals`` say which."""

    def __init__(self, refusals: list[dict[str, str]]) -> None:
        super().__init__("; ".join(r["detail"] for r in refusals))
        self.refusals = refusals


def _key(value: Any) -> bytes:
    try:
        return canonical_json(value)
    except (KernelError, TypeError, ValueError):
        return repr(value).encode("utf-8", "backslashreplace")


def _stored(value: Any) -> Any:
    """*value* as the repository would have stored it: credentials redacted."""
    from opentine._canon import _redact
    from opentine.redaction import redact_value

    return redact_value(_redact(value))


class Values:
    """Recorded values, with everything nested in them."""

    def __init__(self) -> None:
        self.keys: set[bytes] = set()
        self.texts: list[str] = []
        self.blank = False  # an empty text was recorded

    def add(self, value: Any, depth: int = 0) -> None:
        if isinstance(value, str) and not value.strip():
            self.blank = True
        if depth > MAX_DEPTH or value is None or value == "":
            return
        self.keys.add(_key(value))
        if isinstance(value, dict | list):
            for item in value.values() if isinstance(value, dict) else value:
                self.add(item, depth + 1)
        elif isinstance(value, str):
            self.keys.add(_key(value.strip()))
            self.texts.append(value)
            if value.lstrip()[:1] in ("{", "["):
                try:
                    self.add(json.loads(value), depth + 1)
                except (ValueError, RecursionError):
                    pass

    def equal(self, value: Any) -> bool:
        text = value.strip() if isinstance(value, str) else ""
        return _key(value) in self.keys or bool(text and _key(text) in self.keys)

    def hold(self, value: Any) -> bool:
        """Whether the text of *value* stands on its own in one of the texts."""
        if isinstance(value, dict | list) or value is None:
            return self.blank and not value
        text = value.strip() if isinstance(value, str) else _key(value).decode("utf-8")
        if not text:
            return self.blank
        pattern = re.compile(re.escape(text))
        return any(_apart(held, *found.span())
                   for held in self.texts for found in pattern.finditer(held))  # fmt: skip


def _apart(held: str, start: int, end: int) -> bool:
    """Whether ``held[start:end]`` is whole: no part of a longer word or another number."""
    before, after = held[max(0, start - 3) : start], held[end : end + 32]
    if re.match(r"\w", held[start]) and re.search(r"\w\Z", before):
        return False
    if re.match(r"\w", held[end - 1]) and re.match(r"\w", after):
        return False
    # The 3 of 1,003, of 0.3, of .3 and of -3 is not a 3; the 3 of 3-5 and of "(3)" is.
    if held[start].isdigit() and re.search(_NUMBER_BEFORE, before):
        return False
    return not (held[end - 1].isdigit() and re.match(_NUMBER_AFTER, after))


class Produced:
    """What one run recorded: what its steps returned, and what its tools were given."""

    def __init__(self, run: Any) -> None:
        from opentine._eval_dataset import run_item

        self.returned, self.given = Values(), Values()
        self.returned.keys.add(_key(run_item(run, "run")["output"]))
        for step in run.steps:
            self.returned.add(step.outputs)
            if step.v3_kind == "tool" or getattr(step.kind, "value", step.kind) == "tool":
                self.given.add(step.inputs)

    def how(self, output: Any) -> str | None:
        """``exact``, ``contained``, ``tool_input`` or ``None``."""
        stored = _stored(output)
        if self.returned.equal(output):
            return "exact"
        # Two secrets are redacted to one text, so a match after redaction is the weaker one.
        if self.returned.equal(stored) or self.returned.hold(output) or self.returned.hold(stored):
            return "contained"
        for value in (output, stored):
            if self.given.equal(value) or self.given.hold(value):
                return "tool_input"
        return None


def resolve(repo: Any, name: str) -> str | None:
    """The id of the stored run *name* names (an id or a ref), or ``None``."""
    if repo is None:
        return None
    try:
        oid = name if name.startswith("run:") else repo.read_ref(name)
        return oid if oid and oid.startswith("run:") and repo.has(oid) else None
    except (OSError, ValueError, LookupError):
        return None


def alias(repo: Any, name: str) -> str | None:
    """The stored run that *name* means without naming it: a shortened id or ref name."""
    if repo is None:
        return None
    text = name.strip().casefold().removeprefix("refs/")
    try:
        for ref, oid in sorted(repo.list_refs().items()):
            if oid.startswith("run:") and text in (ref.casefold(), ref.casefold().split("/", 1)[1]):
                return oid
        digest = re.fullmatch(r"(?:run:)?(?:sha256:)?([0-9a-f]{7,64})", text)
        if digest:
            start = f"run:sha256:{digest.group(1)}"
            return next((oid for oid in repo.iter_oids() if oid.startswith(start)), None)
    except (OSError, ValueError, LookupError):
        return None
    return None


def check(repo: Any, rows: list[tuple[str, str, Any]]) -> dict[str, dict[str, Any]]:
    """``{run name: {"run", *FOUND, "unchecked"}}`` of ``(item, run, output)``.

    Raises :class:`RunMismatch` when a stored run did not produce an output it is
    named for, cannot be read to tell, or is named by a short form of its id or ref.
    """
    found: dict[str, dict[str, Any]] = {}
    refusals: list[dict[str, str]] = []
    groups: dict[str, list[tuple[str, Any]]] = {}
    for item, run, output in rows:
        groups.setdefault(run, []).append((item, output))
    for name, outputs in groups.items():
        oid = resolve(repo, name)
        row = {"run": oid or name, **dict.fromkeys(FOUND, 0), "unchecked": 0}
        found[name] = row
        if oid is None and (meant := alias(repo, name)):
            detail = f"{name} is not a run id or a ref; if it means {meant}, name that"
            refusals.append({"code": CODE, "detail": detail})
            continue
        if oid is None:
            row["unchecked"] = len(outputs)
            continue
        try:
            produced = Produced(repo.load_run(oid))
        except (OSError, ValueError, LookupError, TypeError) as exc:
            detail = f"{name} cannot be read to check its outputs: {exc}"
            refusals.append({"code": CODE, "detail": detail})
            continue
        missing = []
        for item, output in outputs:
            how = produced.how(output)
            if how is None:
                missing.append(item)
            else:
                row[how] += 1
        if missing:
            shown = ", ".join(missing[:MAX_SHOWN])
            more = f" and {len(missing) - MAX_SHOWN} more" if len(missing) > MAX_SHOWN else ""
            detail = f"{name} did not produce the output of {shown}{more}"
            refusals.append({"code": CODE, "detail": detail})
    if refusals:
        raise RunMismatch(refusals)
    return found


__all__ = ["CODE", "FOUND", "Produced", "RunMismatch", "alias", "check", "resolve"]
