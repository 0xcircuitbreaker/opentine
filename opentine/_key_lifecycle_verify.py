"""Where every verdict meets the key lifecycle (X23, ``_key_lifecycle``).

A signature that verifies still says nothing about whether its key was good when
it signed. :meth:`Windows.judge` answers that for one key fingerprint, and it is the only
place a verdict asks: ``tine verify`` in every output mode, attestations, ``repo
verify`` and ``verify-tag``, proxy witnesses, action manifests and migration.

* :func:`settle` picks the passing block an artifact verdict rests on: the first
  whose key's window accepts it, judged at the verified signing time of *that*
  block (a token covers one signature, and says nothing about another).
* :func:`enforce` turns a refused window into a failed verdict (``mismatch``, the
  state an unpinned key gets, with the ``lifecycle.*`` code in the reason).
* ``tine verify RUN --offline`` reports the window as its own ``key-lifecycle``
  check instead (:func:`lifecycle_check`).
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from opentine._signing_verify import SignatureResult
from opentine._verify_report import Check

NAME = "key-lifecycle"
Tables = tuple[dict[str, dict[str, Any]], ...]


def sources(args: argparse.Namespace | None = None) -> Tables:
    """Registry, trusted agents.toml and trust-policy lifecycle tables.

    ``ValueError`` or ``OSError`` when one cannot be read: no verdict may pass then.
    """
    from opentine._key_lifecycle import agent_lifecycle, check_table, load_registry
    from opentine.commands import who_trust as who_trust

    args = args if args is not None else argparse.Namespace()
    try:
        _, _, agents = who_trust.scope_paths(args)
    except (OSError, ValueError, AttributeError, SystemExit):
        agents = None
    policy = getattr(args, "key_lifecycle", None)
    return load_registry(), agent_lifecycle(agents), check_table(policy) if policy else {}


@dataclass(frozen=True)
class Windows:
    """The key windows in force, or the *error* that kept them from being read.

    An unreadable source refuses every Ed25519 key: which one it revoked is unknown.
    """

    tables: Tables = ()
    error: str | None = None

    def judge(
        self, fingerprint: str | None, *, verified: str | None = None, claimed: Any = None
    ) -> dict[str, str] | None:
        """``{outcome, reason, detail}`` of a signature by *fingerprint*.

        ``None`` when nothing names the key. *verified* is the time a verified token or
        receipt gives this very signature; *claimed* is the signer's own word.
        """
        from opentine._key_lifecycle import evaluate, lifecycle_for

        if fingerprint is None:  # HMAC and post-quantum keys have no window
            return None
        if self.error is not None:
            return {"outcome": "fail", "reason": "lifecycle.unreadable", "detail": self.error}
        named = lifecycle_for(fingerprint, *self.tables)
        if named is None:
            return None
        try:
            when = stamp_of(claimed)
        except ValueError:  # not a time: it shows nothing
            when = None
        outcome, reason, detail = evaluate(named, verified, when)
        return {"outcome": outcome, "reason": reason, "detail": detail}


def stamp_of(claimed: Any) -> str | None:
    from opentine._key_lifecycle import parse_time

    if not isinstance(claimed, str):
        return None
    parse_time(claimed)
    return claimed


def windows(args: argparse.Namespace | None = None) -> Windows:
    """:func:`sources`, never raising: an unreadable one refuses instead."""
    try:
        return Windows(sources(args))
    except (OSError, ValueError) as exc:
        return Windows(error=str(exc))


def settle(
    result: SignatureResult, held: Windows, times: Mapping[str, str] | None = None
) -> SignatureResult:
    """*result* resting on its first passing block with a good key window.

    *times* maps a ``sig:sha256:`` binding to that block's verified signing time.
    With no acceptable block the first passing one stays, its refusal attached.
    """
    if not result.ok:
        return result
    judged = []
    for found in result.passing or (result,):
        state = held.judge(found.key_fingerprint, verified=signed_at(found, times),
                           claimed=found.signed_at)  # fmt: skip
        judged.append(replace(found, lifecycle=state, passing=result.passing))
    order = {"pass": 0, "unavailable-offline": 1, "fail": 2}
    return min(judged, key=lambda r: order[r.lifecycle["outcome"]] if r.lifecycle else 0)


def signed_at(result: SignatureResult, times: Mapping[str, str] | None) -> str | None:
    """The verified signing time of the block *result* rests on, if *times* has one."""
    from opentine._timestamp_sidecar import signature_bound

    if not times or not result.ok or result.block is None:
        return None
    return times.get(signature_bound(result.block))


def refused(state: dict[str, str] | None) -> str | None:
    """``"lifecycle.<code>: <why>"`` when a window refuses its signature."""
    if state is None or state["outcome"] != "fail":
        return None
    return f"{state['reason']}: {state['detail']}"


def withdrawn(fingerprint: str | None, claimed: Any = None) -> str | None:
    """Why a signature by *fingerprint* no longer counts here, for a reader that has a list of
    trusted keys and no verified time: the key is revoked, or *claimed* is outside its window."""
    return refused(windows().judge(fingerprint, claimed=claimed))


def withdrawn_block(block: Any, public_key: Any = None, verified: str | None = None) -> str | None:
    """:func:`withdrawn` for a document's own signature *block*, which verified."""
    from opentine._signing_pins import used_key_fingerprint

    claimed = block.get("signed_at") if isinstance(block, dict) else None
    key = used_key_fingerprint(block, public_key)
    return refused(windows().judge(key, verified=verified, claimed=claimed))


def withdrawn_rows(rows: list[dict[str, Any]]) -> str | None:
    """:func:`withdrawn` for signed rows (eval verdicts): the first reason one gives."""
    held = windows()
    signed = {(row["signer"], str(row["signature"].get("signed_at"))) for row in rows}
    found = (refused(held.judge(who, claimed=at)) for who, at in sorted(signed))
    return next(filter(None, found), None)


def enforce(result: SignatureResult) -> SignatureResult:
    """*result*, failed when its key's window refused it."""
    why = refused(result.lifecycle)
    if why is None or not result.ok:
        return result
    return replace(result, ok=False, state="mismatch", reason=why)


def envelope(result: Any, receipt: Any, args: argparse.Namespace) -> Any:
    """An attestation's ``EnvelopeResult``, failed when its key's window refuses it.

    A DSSE envelope states no time of its own. A transparency-log receipt that
    verified over this signature gives one: the log's integration time. A keyless
    signature is judged by its certificate instead.
    """
    from datetime import UTC, datetime

    from opentine._key_lifecycle import stamp

    if not result.ok or result.status not in ("verified", "verified-tofu"):
        return result
    logged = getattr(receipt, "integrated_time", None)
    good = getattr(receipt, "status", None) == "verified" and logged
    when = stamp(datetime.fromtimestamp(logged, tz=UTC)) if good else None
    state = windows(args).judge(result.key_fingerprint, verified=when)
    why = refused(state)
    if why:
        return replace(result, ok=False, status="mismatch", reason=why, lifecycle=state)
    return replace(result, lifecycle=state)


def lifecycle_check(result: SignatureResult | None, verified: str | None) -> Check | None:
    """The ``key-lifecycle`` check, or ``None`` when no window names the signer."""
    if result is None or not result.ok or result.lifecycle is None:
        return None
    state = result.lifecycle
    basis = (f"lifecycle of {result.key_fingerprint} at the "
             f"{'verified' if verified else 'unverified'} signing time")  # fmt: skip
    return Check(NAME, state["outcome"], state["reason"], state["detail"], basis,
                 required=state["outcome"] == "fail")  # fmt: skip


__all__ = [
    "NAME",
    "Tables",
    "Windows",
    "enforce",
    "envelope",
    "lifecycle_check",
    "refused",
    "settle",
    "signed_at",
    "sources",
    "windows",
]
