"""Stable machine-readable JSON for the read-only ``tine`` commands.

With ``--json`` each command below writes exactly one JSON object to stdout and
nothing else. The rich human rendering is unchanged and stays the default, so
``--json`` is purely additive. These objects are a machine interface: within a
major version fields are added, never renamed or removed, and keys are emitted
sorted so two runs of a command diff cleanly. Every value passes through
``json_safe`` in its strict mode, so untrusted recorded content cannot make the
output unserializable and cannot be silently truncated into it either: a
structure past the format's nesting bound, or a cyclic one, is refused rather
than written as a marker. Every object carries ``command``, naming its schema.

Every ``--json`` surface in the CLI writes through :func:`serialize` — here, in
:mod:`opentine.commands.json_flow`, :mod:`opentine.commands.json_surface`,
:mod:`opentine.commands.json_pricing`, and in ``tine export`` for its stdout,
``--output`` and OTLP bodies alike — so no command can grow its own spelling of
``json.dumps``. The five v3 plumbing verbs (``fsck``, ``object``,
``migrate-v3``, ``fetch``, ``push``) are the documented exception: they are
machine reports with no human rendering to replace, so they print bare JSON
unconditionally and take no ``--json`` flag. Their bytes predate this writer and
are pinned by tests, so they keep their own ``json.dumps`` — changing them would
break scripts that already parse them.

The schema below is this module's; the two row shapes more than one command
renders — a step and a legacy index entry — are *built* in
:mod:`opentine.commands.json_rows` so ``show`` and ``repo-show``, ``ls`` and
``search``, cannot drift apart on their key sets.

A failure that stops the command from producing a result is *not* JSON: a run
``show`` or ``cost`` cannot find, an unreadable key file, or a bad filter prints
a human message and exits non-zero, so a script must check the exit status. A
failure that *is* the result still comes out as the object, with the exit status
following it: ``verify`` emits ``ok: false`` — including for a target it could
not read at all — and exits 1, and ``cost`` emits ``over_budget: true`` and
exits 1.

``tine show RUN --json``
    ``command``  ``"show"``
    ``path``     str — file or repository the run was read from
    ``run``      object — ``id``, ``short_id``, ``status``, ``model``,
                 ``created_at``, ``total_cost``, ``step_count``, ``tags`` (list
                 of str), ``user_prompt``, ``system_prompt``
    ``steps``    array — one object per step in recorded order: ``id``,
                 ``short_id``, ``kind``, ``parent_ids`` (list of str),
                 ``provider``, ``model``, ``cost``, ``duration``,
                 ``timestamp``, ``inputs``, ``outputs``, ``usage``,
                 ``billing``, ``error``, ``tool``.  ``provider`` is the recorded
                 provider string, ``""`` for a step captured before 0.8.0 or by
                 a source that never named one

``tine verify RUN --json``
    ``command``    ``"verify"``
    ``path``       str — the target as verify resolved it
    ``ok``         bool — integrity passed and, when checked, the signature too
    ``integrity``  object — ``ok``, ``algorithm``, ``expected``, ``actual``,
                   ``reason``, ``draft``
    ``signature``  object or null — null unless key material,
                   ``--require-signature``, or ``--trust-embedded-key`` armed
                   the check, and also null when integrity failed, because
                   integrity is the gate and verify stops there exactly as the
                   human rendering does; otherwise ``ok``, ``state``,
                   ``algorithm``, ``key_id``, ``signer``, ``signed_at``,
                   ``reason``

``tine ls --json`` and ``tine search QUERY --json``
    ``command``  ``"ls"`` or ``"search"``
    ``query``    str — search only: the joined query string
    ``count``    int — number of entries in ``runs``
    ``runs``     array — legacy index rows, newest first for ``ls``: ``run_id``,
                 ``short_id``, ``status``, ``model``, ``steps``, ``cost``,
                 ``created_at``, ``mtime``, ``format_version``, ``tags`` (list
                 of str), ``file``, ``unreadable``, ``cost_status``, ``calls``,
                 ``unknown_calls``, ``partial_calls``, ``past_promise_calls``

``tine cost RUN --json``
    ``command``        ``"cost"``
    ``run_id``         str
    ``short_id``       str
    ``total_cost``     float — the sum of the prices that are known
    ``cost_status``    str — ``"complete"``, ``"partial"`` (``total_cost`` is a lower
                       bound) or ``"unknown"`` (no call has a price)
    ``calls``          int — model calls; ``unknown_calls``, ``partial_calls`` and
                       ``past_promise_calls`` count those with no price, with half a
                       price, and priced after the day the price was promised until
    ``total_tokens``   int — text tokens only, as in a signed cost statement
    ``input_tokens``   int
    ``output_tokens``  int
    ``all_total_tokens``  int — image, audio and video tokens included; likewise
                       ``all_input_tokens`` and ``all_output_tokens``
    ``by_model``       object — model id -> cost
    ``by_kind``        object — step kind -> cost
    ``prices_checked``  object — price card id -> the day that price was last read
                       (null when not recorded), for cards in the current catalog
    ``budget``         object or null — ``max_cost``, ``max_steps``,
                       ``max_duration``, ``max_usage``, ``on_breach``,
                       ``strict_cost``
    ``budget_state``   object or null — the recorded breach state, verbatim
    ``over_budget``    bool — true when ``budget_state`` records a breach, which
                       is also when the command exits 1
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from opentine._cost_known import run_known, run_tokens
from opentine._jsonsafe import json_exact
from opentine.commands.json_rows import _entry, _step
from opentine.core import Run, short_id


def serialize(payload: dict[str, Any], *, indent: int | None = 2) -> str:
    """The one JSON spelling every machine surface writes.

    ``emit`` is stdout; ``tine export`` also writes documents to ``--output``
    and onto the wire. All three go through this function so the sorting, the
    ``json_safe`` coercion, and the separators cannot drift apart — only
    ``indent`` differs, and only because a wire body is not read by a human.

    The coercion is the *strict* one: lenient ``json_safe`` replaces an
    over-deep or cyclic branch with a ``"[MAX_DEPTH]"``/``"[CIRCULAR]"`` string,
    which is right on import (untrusted data must land in the store) and wrong
    here — a run that loaded fine exported a corrupt document, exit 0, and
    re-imported with the content gone. Strict raises instead, at the format's
    own bound, so what a reader accepts is written verbatim and the rest exits 1.
    """
    return json.dumps(json_exact(payload), sort_keys=True, indent=indent)


def emit(payload: dict[str, Any]) -> None:
    """Write one JSON object to stdout.

    Deliberately ``print`` and not the Rich console: machine output must not be
    wrapped, coloured, or have square brackets read as markup.
    """
    print(serialize(payload))


def emit_show(run: Run, path: str | Path, assurance: dict[str, Any] | None = None) -> None:
    emit(
        {
            "command": "show",
            "path": str(path),
            "run": {
                "id": run.id,
                "short_id": short_id(run.id),
                "status": run.status.value,
                "model": run.model_info,
                "created_at": run.created_at,
                "total_cost": run.total_cost,
                "step_count": len(run.steps),
                "tags": list(run.tags),
                "user_prompt": run.user_prompt,
                "system_prompt": run.system_prompt,
            },
            "steps": [_step(step) for step in run.steps],
            **({"assurance": assurance} if assurance is not None else {}),
        }
    )


def emit_verify(target: str | Path, integrity: Any, signature: Any) -> None:
    emit(
        {
            "command": "verify",
            "path": str(target),
            "ok": bool(integrity.ok and (signature is None or signature.ok)),
            "integrity": {
                "ok": bool(integrity.ok),
                "algorithm": integrity.algorithm,
                "expected": integrity.expected,
                "actual": integrity.actual,
                "reason": integrity.reason,
                "draft": bool(integrity.draft),
            },
            "signature": None
            if signature is None
            else {
                "ok": bool(signature.ok),
                "state": signature.state,
                "algorithm": signature.algorithm,
                "key_id": signature.key_id,
                "signer": signature.signer,
                "signed_at": signature.signed_at,
                "reason": signature.reason,
            },
        }
    )


def emit_entries(command: str, entries: list[Any], *, query: str | None = None) -> None:
    payload: dict[str, Any] = {
        "command": command,
        "count": len(entries),
        "runs": [_entry(entry) for entry in entries],
    }
    if query is not None:
        payload["query"] = query
    emit(payload)


def emit_cost(run: Run) -> bool:
    """Emit the cost object; return whether the run records a budget breach."""
    from opentine.commands.cost_show import prices_checked

    breakdown = run.cost_breakdown()
    budget = run.budget()
    state = run.metadata.get("budget_state")
    breached = bool(isinstance(state, dict) and state.get("breached"))
    emit(
        {
            "command": "cost",
            "run_id": run.id,
            "short_id": short_id(run.id),
            "total_cost": breakdown.total_cost,
            "total_tokens": breakdown.total_tokens,
            "input_tokens": breakdown.input_tokens,
            "output_tokens": breakdown.output_tokens,
            "by_model": dict(breakdown.by_model),
            "by_kind": dict(breakdown.by_kind),
            **run_known(run).to_dict(),
            **run_tokens(run),
            "prices_checked": prices_checked(run),
            "budget": None
            if budget is None
            else {
                "max_cost": budget.max_cost,
                "max_steps": budget.max_steps,
                "max_duration": budget.max_duration,
                "max_usage": budget.max_usage,
                "on_breach": budget.on_breach,
                "strict_cost": budget.strict_cost,
            },
            "budget_state": state if isinstance(state, dict) else None,
            "over_budget": breached,
        }
    )
    return breached
