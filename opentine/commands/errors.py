"""One way for a ``tine`` command to fail: a stderr line, and JSON under ``--json``.

0.36 (A1/A2) replaces the per-module ``_fail`` helpers, which printed the error
on stdout -- where a script parsing ``--json`` output read it as a corrupt
payload. A refusal now writes one human line to stderr and, when the invocation
asked for ``--json``, one ``{"error": {"code": ..., "message": ...}}`` object on
stdout, then exits with a documented status (docs/CLI.md "Exit codes"):

==  ===================  ==================================================
0   ok
1   error                any other failure
2   usage                bad flags or arguments (argparse, refused combos)
3   not_found            a run, ref or object that does not exist
4   verification_failed  a signature, digest or verdict did not hold
5   budget_exhausted     a budget or limit stopped the work
6   trust_required       needs a trust decision or is unsupported here
==  ===================  ==================================================

0.99.12 (CLI-6, RSI-6) types the ``code``: besides the names above, a failure
that keeps exit 1 may carry a more specific ``code`` -- ``no_repository`` (no
``.tine`` repository where one is needed) or ``refused`` (a policy or safety
refusal) -- and any error may carry an optional ``reason`` slug that narrows it
(``run``, ``ref``, ``step``). :func:`classify` maps the library's typed
not-found exceptions centrally. Under ``--json`` the error goes to stdout only;
no human line is written to stderr.
"""

from __future__ import annotations

import json
import re
import sys
from typing import NoReturn

from rich.console import Console

ERROR, USAGE, NOT_FOUND, VERIFICATION_FAILED, BUDGET_EXHAUSTED, TRUST_REQUIRED = range(1, 7)
CODES = {
    ERROR: "error",
    USAGE: "usage",
    NOT_FOUND: "not_found",
    VERIFICATION_FAILED: "verification_failed",
    BUDGET_EXHAUSTED: "budget_exhausted",
    TRUST_REQUIRED: "trust_required",
}

#: ``code`` names that keep exit 1 (ERROR) but say more than ``error``.
NO_REPOSITORY, REFUSED = "no_repository", "refused"
KINDS = frozenset({*CODES.values(), NO_REPOSITORY, REFUSED})
INVALID_REF = "invalid ref name: "
_REASON = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

_state = {"json": False, "quiet": False}
#: The last error reported, for a caller that renders it later (the --json fallback).
last_error: dict = {"message": None, "extra": None, "kind": None, "reason": None}


def set_json_mode(enabled: bool) -> bool:
    """Whether errors are also emitted as JSON on stdout; returns the old mode."""
    previous, _state["json"] = _state["json"], bool(enabled)
    return previous


def json_mode() -> bool:
    return _state["json"]


def set_quiet(enabled: bool) -> bool:
    """Whether human error lines are withheld from stderr (a ``--json`` invocation)."""
    previous, _state["quiet"] = _state["quiet"], bool(enabled)
    return previous


def quiet() -> bool:
    return _state["quiet"] or _state["json"]


def classify(exc: BaseException | None) -> tuple[int, str | None, str | None]:
    """``(exit code, code name, reason)`` for a typed library exception, else ERROR."""
    from opentine._not_found import NoRepository, NotFound
    from opentine._usage_error import UsageError

    if isinstance(exc, UsageError):
        return USAGE, None, None
    if isinstance(exc, NotFound):
        return NOT_FOUND, None, exc.reason
    # normalize_ref's refusal stays a plain ValueError (its class name is part of
    # the published conformance vectors), so it is recognised by its message.
    if isinstance(exc, ValueError) and str(exc).startswith(INVALID_REF):
        return USAGE, None, "ref"
    if isinstance(exc, NoRepository):
        return ERROR, NO_REPOSITORY, None
    from opentine.repository._refs import RefNameTooLong

    if isinstance(exc, RefNameTooLong):  # 0.99.13 (SEC-4): ENAMETOOLONG on a ref write
        return ERROR, REFUSED, RefNameTooLong.reason
    return ERROR, None, None


def error_payload(
    message: object, code: int = ERROR, *, kind: str | None = None, reason: str | None = None
) -> dict:
    """The ``--json`` error object; ``code`` is *kind*, else the exit status's name."""
    from opentine.commands.text import plain_text

    name = kind if kind in KINDS else CODES.get(code, "error")
    body = {"code": name, "exit_code": code, "message": plain_text(message)}
    if reason and _REASON.match(reason):
        body["reason"] = reason
    return {"error": body}


def note(markup: str) -> None:
    """One human diagnostic line (Rich markup) on stderr; withheld under ``--json``."""
    if not quiet():
        Console(stderr=True, emoji=False).print(markup, highlight=False, soft_wrap=True)


#: What to do next, by what the message says. Shown to a person only: ``--json``
#: keeps the bare message.
_NEXT = (
    (re.compile(r"invalid ref name: '[a-z0-9._-]+'$"), "a ref is spelled like `heads/main`"),
    (
        re.compile(r"(no such ref|no such ref or object|no such ref or run)\b"),
        "`tine log --all` lists the runs; a new repository has none until `tine record` "
        "or `tine import`",
    ),
    (
        re.compile(r"Run not found: "),
        "`tine log --all` lists a repository's runs, `tine log --legacy` the files in .tine_runs",
    ),
)


def next_step(text: str) -> str:
    return next((f" ({hint})" for says, hint in _NEXT if says.search(text)), "")


def report(
    message: object,
    code: int = ERROR,
    *,
    prefix: str = "",
    extra: dict | None = None,
    kind: str | None = None,
    reason: str | None = None,
) -> None:
    """Write *message* to stderr, or its JSON form to stdout under ``--json``."""
    from opentine.commands.common import _terminal

    text = f"{prefix}{message}"
    last_error.update(message=text, extra=extra, kind=kind, reason=reason)
    if not quiet():
        Console(stderr=True, emoji=False).print(
            f"[red]{_terminal(text + next_step(text))}[/]", soft_wrap=True
        )
    if json_mode():
        payload = {**(extra or {}), **error_payload(text, code, kind=kind, reason=reason)}
        sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
        sys.stdout.flush()


def error(
    message: object,
    code: int = ERROR,
    *,
    prefix: str = "",
    extra: dict | None = None,
    kind: str | None = None,
    reason: str | None = None,
) -> SystemExit:
    """Report *message* and return the ``SystemExit`` the caller raises."""
    report(message, code, prefix=prefix, extra=extra, kind=kind, reason=reason)
    return SystemExit(code)


def fail(
    message: object,
    code: int = ERROR,
    *,
    prefix: str = "",
    cause: BaseException | None = None,
    extra: dict | None = None,
    kind: str | None = None,
    reason: str | None = None,
) -> NoReturn:
    """Report *message* and exit with *code*; a typed *cause* refines an ERROR."""
    if code == ERROR and kind is None:
        code, kind, typed = classify(cause)
        reason = reason or typed
    raise error(message, code, prefix=prefix, extra=extra, kind=kind, reason=reason) from cause


def not_found(message: object, reason: str, *, prefix: str = "") -> NoReturn:
    """Refuse with exit 3 (``not_found``) and *reason* (``run``, ``ref``, ``step``)."""
    fail(message, NOT_FOUND, prefix=prefix, reason=reason)


def run_not_found(run_id: object, *, prefix: str = "") -> NoReturn:
    """The one ``Run not found: ID`` refusal: exit 3, ``not_found``, reason ``run``."""
    not_found(f"Run not found: {run_id}", "run", prefix=prefix)


__all__ = [
    "CODES",
    "KINDS",
    "NOT_FOUND",
    "NO_REPOSITORY",
    "REFUSED",
    "USAGE",
    "classify",
    "error",
    "error_payload",
    "fail",
    "json_mode",
    "not_found",
    "note",
    "quiet",
    "report",
    "run_not_found",
    "set_json_mode",
    "set_quiet",
]
