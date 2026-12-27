"""``tine eval compare --ci``: the statistical comparison's CLI half (0.58)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def compare_ci(args: argparse.Namespace, public_key: bytes | None) -> dict[str, Any]:
    from opentine._canon import atomic_write_text
    from opentine._eval_compare import attest, statistical
    from opentine._signing_keys import ed25519_private_from_file

    if args.attest and not args.out:
        raise ValueError("--attest needs --output FILE")
    row = statistical(Path(args.left), Path(args.right), method=args.ci, alpha=args.alpha,
                      seed=args.seed, resamples=args.resamples,
                      public_key=public_key)  # fmt: skip
    data = row.pop("export")
    if args.attest and row["significance"]["reason"] == "sample-too-small":
        raise ValueError(f"n={row['significance']['n']} is too small to attest a comparison "
                         f"(at least {row['significance']['min_n']})")  # fmt: skip
    if args.export and data is not None:
        atomic_write_text(Path(args.export), json.dumps(data, indent=2, sort_keys=True) + "\n")
        row["export"] = args.export
    if args.attest:
        row["export"] = data
        key = ed25519_private_from_file(args.attest, signer=False)
        document = attest(row, key, signed_at=args.signed_at)
        atomic_write_text(Path(args.out), json.dumps(document, indent=2, sort_keys=True) + "\n")
        row["export"] = args.export
        row["attestation"] = args.out
    return row


#: Why a change is not called significant; those in REFUSED overrule ``--ci``.
WHY = {"not-comparable": "the evals scored other items or used another scorer",
       "coverage-missing": "coverage.json is missing or does not verify",
       "clusters-differ": "the evals put an item in different clusters",
       "items-differ": "an item was scored on one side only",
       "sample-too-small": "too few items", "no-shared-items": "no item in both",
       "eval-not-verified": "an eval does not verify",
       "interval-unresolved": "too few --resamples for this --alpha",
       "not-significant": "no significant change"}  # fmt: skip
REFUSED = ("not-comparable", "items-differ", "sample-too-small")


def called(row: dict[str, Any]) -> None:
    """One line per metric: the change, its interval, the test and the call."""
    from opentine.commands.common import console

    head = f"significance  n={row['n']} {row['unit']}s  alpha={row['alpha']}"
    if not row["metrics"]:
        head += f"  no call: {WHY[row['reason']]}"
    console.print(head, highlight=False, markup=False)
    for name, m in row["metrics"].items():
        ci = f"[{m['ci'][0]}, {m['ci'][1]}]" if m["ci"] else "[no interval]"
        if m["significant"]:
            text = "significant " + ("improvement" if float(m["delta"]) > 0 else "regression")
        else:
            text = WHY[m["reason"]]
            if m["reason"] == "sample-too-small":
                text = f"no call: n={row['n']}, at least {row['min_n']} needed"
            elif m["reason"] != "not-significant":
                text = f"no call: {text}"
            if m["reason"] == "items-differ":
                text += f" ({row['unpaired']['a']} only in A, {row['unpaired']['b']} only in B)"
        test = f"p={m['p_value']} ({m['test']}; {m['interval']} interval)"
        console.print(f"  {name:<10} {m['delta']:>10}  {ci}  {test}  {text}", highlight=False,
                      markup=False)  # fmt: skip


def table(row: dict[str, Any]) -> None:
    from opentine.commands.common import console

    stats, calls = row["stats"], row["significance"]["metrics"]
    console.print(f"{stats['method']}  n={stats['n']}  alpha={stats['alpha']}  "
                  f"seed={stats['seed']}  resamples={stats['resamples']}",
                  highlight=False, markup=False)  # fmt: skip
    console.print(f"  {'metric':<10} {'A':>9} {'B':>9} {'delta':>10}  {'interval / p':<24} verdict",
                  highlight=False, markup=False)  # fmt: skip
    for name, m in stats["metrics"].items():
        spread = f"[{m['ci'][0]}, {m['ci'][1]}]" if m["ci"] else f"p={m['p_value']}"
        why = calls.get(name, {}).get("reason")
        verdict = (f"no call: {WHY[why]}" if m["significant"] and why in REFUSED
                   else "REGRESSION" if m["regression"] else "improvement" if m["improvement"]
                   else "no significant change")  # fmt: skip
        console.print(f"  {name:<10} {m['a'] or '-':>9} {m['b'] or '-':>9} {m['delta']:>10}  "
                      f"{spread:<24} {verdict}", highlight=False, markup=False)  # fmt: skip


__all__ = ["called", "compare_ci", "table"]
