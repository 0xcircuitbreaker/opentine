"""Whether a scored output came from the run it names.

A run stored in the repository answers for itself: the output must be a value the
run recorded. The values are what its steps returned, what its tool calls were given
(an answer submitted through a tool), everything nested in either, and JSON held in
a string. An output is ``exact`` when it is one of those values, ``contained`` when
its text stands as a whole word or phrase inside one (an answer cut out of a longer
reply) and a mismatch otherwise. A run that is not stored here cannot be checked:
its outputs are ``unchecked``.

``contained`` is the weaker finding: a one-word output such as ``yes`` is found in
many runs. The result records which of the two each run got.
"""

from __future__ import annotations

import json
import re
from typing import Any

from opentine.kernel import KernelError, canonical_json

CODE = "eval.run-mismatch"
MAX_DEPTH = 40
MAX_SHOWN = 5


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


class Produced:
    """The values one run recorded."""

    def __init__(self, run: Any) -> None:
        from opentine._eval_dataset import run_item

        self.keys: set[bytes] = set()
        self.texts: list[str] = []
        self.keys.add(_key(run_item(run, "run")["output"]))
        for step in run.steps:
            self._add(step.outputs, 0)
            if step.v3_kind == "tool" or getattr(step.kind, "value", step.kind) == "tool":
                self._add(step.inputs, 0)

    def _add(self, value: Any, depth: int) -> None:
        if depth > MAX_DEPTH or value is None or value == "":
            return
        self.keys.add(_key(value))
        if isinstance(value, dict | list):
            for item in value.values() if isinstance(value, dict) else value:
                self._add(item, depth + 1)
        elif isinstance(value, str):
            self.keys.add(_key(value.strip()))
            self.texts.append(value)
            if value.lstrip()[:1] in ("{", "["):
                try:
                    self._add(json.loads(value), depth + 1)
                except (ValueError, RecursionError):
                    pass

    def how(self, output: Any) -> str | None:
        """``exact``, ``contained`` or ``None``."""
        for value in (output, _stored(output)):
            text = value.strip() if isinstance(value, str) else None
            if _key(value) in self.keys or (text and _key(text) in self.keys):
                return "exact"
            if text is None and not isinstance(value, dict | list):
                text = _key(value).decode("utf-8")
            if text and self._contains(text):
                return "contained"
        return None

    def _contains(self, text: str) -> bool:
        left = r"(?<!\w)" if re.match(r"\w", text) else ""
        right = r"(?!\w)" if re.search(r"\w\Z", text) else ""
        pattern = re.compile(left + re.escape(text) + right)
        return any(pattern.search(held) for held in self.texts)


def resolve(repo: Any, name: str) -> str | None:
    """The id of the stored run *name* names (an id or a ref), or ``None``."""
    if repo is None:
        return None
    try:
        oid = name if name.startswith("run:") else repo.read_ref(name)
        return oid if oid and oid.startswith("run:") and repo.has(oid) else None
    except (OSError, ValueError, LookupError):
        return None


def check(repo: Any, rows: list[tuple[str, str, Any]]) -> dict[str, dict[str, Any]]:
    """``{run name: {"run", "exact", "contained", "unchecked"}}`` of ``(item, run, output)``.

    Raises :class:`RunMismatch` when a stored run did not produce an output it is
    named for, or cannot be read to tell.
    """
    found: dict[str, dict[str, Any]] = {}
    refusals: list[dict[str, str]] = []
    groups: dict[str, list[tuple[str, Any]]] = {}
    for item, run, output in rows:
        groups.setdefault(run, []).append((item, output))
    for name, outputs in groups.items():
        oid = resolve(repo, name)
        row = {"run": oid or name, "exact": 0, "contained": 0, "unchecked": 0}
        found[name] = row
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


__all__ = ["CODE", "Produced", "RunMismatch", "check", "resolve"]
