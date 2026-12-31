"""``tine promote TARGET --baseline LABEL``: signed promotion, revert, canary (0.58)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from opentine import _safe_write
from opentine._utc import now
from opentine.commands.errors import ERROR, fail


def add_signed_promote_args(p: Any) -> None:
    """``tine promote TARGET --baseline LABEL ...`` on the existing ``promote`` verb."""
    p.add_argument("--baseline", metavar="LABEL", help="Signed promotion: the label to move")
    p.add_argument("--key", metavar="KEY", help="Ed25519 private key that signs (--baseline)")
    p.add_argument("--policy", metavar="TOML", help="Promotion policy ([promote] table)")
    p.add_argument("--baseline-evals", metavar="DIR", help="The baseline's eval folder")
    p.add_argument("--evals", metavar="DIR", help="The candidate's eval folder")
    p.add_argument("--holdout", nargs=2, metavar=("BASE_DIR", "CAND_DIR"),
                   help="Holdout eval folders: baseline, then candidate")  # fmt: skip
    p.add_argument("--approval", action="append", default=[], metavar="FILE",
                   help="A signed approval (--approve); repeatable")  # fmt: skip
    p.add_argument("--policy-attestation", action="append", default=[], metavar="FILE",
                   help="A signed policy (--sign-policy), for a 'policy' role")  # fmt: skip
    p.add_argument("--spent", metavar="USD", help="Spend to check against the cap (required)")
    p.add_argument("--sealed-holdout", action="append", default=[], metavar="DIR",
                   help="A sealed holdout whose exposure budget must hold (0.60)")  # fmt: skip
    p.add_argument("--canary-lengths", metavar="FILE",
                   help="Canary code lengths; a failed canary-check refuses")  # fmt: skip
    p.add_argument("--require-admission", action="append", default=[], metavar="POLICY",
                   help="A policy (name, ./file or sha256: digest) that must have admitted "
                   "TARGET (tine policy check --key-file); repeatable (0.75)")  # fmt: skip
    p.add_argument("--admission-param", action="append", default=[], metavar="NAME=VALUE",
                   help="A policy param for the --require-admission input (as tine policy "
                   "check --param); repeatable")  # fmt: skip
    p.add_argument("--admission-evals", action="append", default=[], metavar="DIR",
                   help="An eval folder for the --require-admission input (as tine policy "
                   "check --evals); repeatable")  # fmt: skip
    p.add_argument("--admission-holdout", action="append", default=[], metavar="DIR",
                   help="A sealed holdout for the --require-admission input (as tine policy "
                   "check --holdout); repeatable")  # fmt: skip
    p.add_argument("--admission-budget", metavar="SUBJECT",
                   help="The budget subject of the --require-admission input (as tine policy "
                   "check --budget)")  # fmt: skip
    p.add_argument("--loop", metavar="LOOP", help="Refuse when LOOP is stopped (tine loop stop)")
    p.add_argument("--plan", metavar="FILE", help="Signed analysis plan (tine eval plan) (0.86)")
    p.add_argument("--reveal", metavar="FILE", help="The plan's seed reveal (tine eval reveal)")
    p.add_argument("--lineage", metavar="DIR",
                   help="Lineage folder that counts candidates (REPO/.tine/lineage)")  # fmt: skip
    p.add_argument("--training-data", action="append", default=[], metavar="FILE",
                   help="A dataset the candidate was trained on: checked for taint, the "
                   "self-generated audit and provenance (0.92); repeatable")  # fmt: skip
    p.add_argument("--state", metavar="DIR", help="Label state (default REPO/.tine/promotion)")
    p.add_argument("--out", metavar="DIR", help="Where decisions go (a FILE for --approve)")
    p.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--approve", action="store_true", help="Sign an approval for TARGET")
    mode.add_argument("--sign-policy", action="store_true",
                      help="Sign TARGET, a [promote] policy file")  # fmt: skip
    mode.add_argument("--revert", action="store_true", help="Revert LABEL from TARGET")
    mode.add_argument("--canary", metavar="DIR", help="Canary eval folder; revert on regression")
    p.add_argument("--reason", default="manual", help="Why --revert (recorded, signed)")


def _run(args: argparse.Namespace) -> dict[str, Any]:
    from opentine import promotion as promotion
    from opentine._signing_keys import ed25519_private_from_file
    from opentine.promotion.checks import load_policy

    if not args.key:
        raise ValueError("--baseline needs --key-file KEY")
    key = ed25519_private_from_file(args.key, signer=False)
    state = Path(args.state) if args.state else Path(args.repo) / promotion.STATE
    if args.approve or args.sign_policy:
        if not args.out:
            raise ValueError("--approve and --sign-policy need --output FILE")
        if args.sign_policy:
            from opentine.promotion.pins import sign_policy

            document = sign_policy(key, load_policy(Path(args.target)), args.at or now())
        else:
            document = promotion.approve(key, args.target, args.baseline, state=state, at=args.at)
        _safe_write.make_dir(Path(args.out).parent)
        _safe_write.write_bytes(
            Path(args.out), (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
        )
        action = "sign-policy" if args.sign_policy else "approve"
        row = {"action": action, "candidate": args.target, "out": args.out, "refusals": []}
        return row | ({"label": args.baseline} if args.baseline else {})
    if not (args.policy and args.out):
        raise ValueError("--policy and --output are required")
    from opentine import _promotion_require as floor

    require = floor.load(_tine_dir(args.repo, state))  # RSI-3: the repository's floor
    policy = floor.floor(load_policy(Path(args.policy)), require)
    common = {"state": state, "out": Path(args.out),
              "at": args.at}  # fmt: skip
    if args.revert:
        return promotion.revert(key, policy, args.target, args.baseline, reason=args.reason,
                                **common)  # fmt: skip
    if not args.baseline_evals:
        raise ValueError("--baseline-evals is required")
    if args.canary:
        return promotion.canary(key, policy, args.target, args.baseline,
                                baseline=Path(args.baseline_evals),
                                canary_evals=Path(args.canary), **common)  # fmt: skip
    if not args.evals:
        raise ValueError("--evals is required")
    if args.spent is None:
        raise ValueError("--spent USD is required: the budget cap is checked against it")
    holdout = (Path(args.holdout[0]), Path(args.holdout[1])) if args.holdout else None
    from opentine.promotion import PromotionRefused
    from opentine.promotion.admission import refusals

    specs = floor.admission_specs(args.require_admission, require)
    if not_admitted := floor.gate_refusals(policy, require) + refusals(
        Path(args.repo), args.target, specs, args.admission_param,
        evals=args.admission_evals, holdouts=args.admission_holdout,
        budget=args.admission_budget,
    ):  # fmt: skip
        raise PromotionRefused(not_admitted)  # before the gate can move the label
    from opentine.promotion.data import training_findings

    trained, advice = training_findings(policy, Path(args.repo),
                                        [Path(p) for p in args.training_data])  # fmt: skip
    if trained:
        raise PromotionRefused(trained)  # 0.92: tainted or unaudited training data
    result = promotion.promote(key, policy, args.target, args.baseline,
                             baseline=Path(args.baseline_evals), evals=Path(args.evals),
                             holdout=holdout, approvals=[Path(a) for a in args.approval],
                             spent=args.spent, repo_path=Path(args.repo),
                             loop=args.loop, **common, policy_attestations=[
                                 Path(a) for a in args.policy_attestation],
                             sealed_holdouts=[Path(d) for d in args.sealed_holdout],
                             canary_lengths=Path(args.canary_lengths) if args.canary_lengths
                             else None, **_plan_args(args))  # fmt: skip
    result["advisories"] = result.get("advisories", []) + advice
    result["evidence"] = {"policy_sha256": (require or {}).get("sha256"), "admission": specs,
                          "min_n": policy["min_n"], "min_approvals": policy["min_approvals"],
                          "inputs": [row["uri"] for row in result["inputs"]]}  # fmt: skip
    return result


def _tine_dir(repo: str, state: Path) -> Path | None:
    """--repo's ``.tine``; refused when a floor it would miss sits beside it or --state."""
    from opentine._promotion_require import FILE_NAME
    from opentine.repo import Repo

    try:
        path: Path | None = Repo.open(repo).path.resolve()
    except (OSError, ValueError, LookupError):
        path = None  # no repository at --repo: no floor of its own
    held = next((p for p in Path(state).resolve().parents if p.name == ".tine"), None)
    for tine in {(Path(repo) / ".tine").resolve(), held} - {path, None}:
        floor_file = tine / FILE_NAME
        if floor_file.exists() or floor_file.is_symlink():
            raise ValueError(f"{floor_file} applies to this promotion, but --repo cannot load it")
    return path


def _plan_args(args: argparse.Namespace) -> dict[str, Path | None]:
    return {name: Path(getattr(args, name)) if getattr(args, name, None) else None
            for name in ("plan", "reveal", "lineage")}  # fmt: skip


def cmd_signed_promote(args: argparse.Namespace) -> None:
    from opentine._key_store import PassphraseUnavailable
    from opentine._signing_keys import SignatureError
    from opentine.commands.common import console
    from opentine.commands.json import emit
    from opentine.promotion import PromotionRefused

    try:
        row = {"ok": True, **_run(args)}
    except PromotionRefused as exc:
        row = {"ok": False, "action": "refused", "label": args.baseline,
               "candidate": args.target, "refusals": exc.refusals}  # fmt: skip
    except (PassphraseUnavailable, SignatureError, OSError, ValueError, KeyError) as exc:
        fail(exc, ERROR, prefix="promote: ", cause=exc)
    if args.json:
        emit({"command": "promote", **row})
    elif row["ok"]:
        holder = row.get("current", row["candidate"])
        label = row.get("label", "policy")
        console.print(f"{row['action'].upper()} {label}: {holder}", markup=False)
        if row.get("skills"):
            skills = row["skills"]
            console.print(f"  skill {skills['from']} -> {skills['to']} ({skills['label']})",
                          markup=False, highlight=False)  # fmt: skip
        for item in row.get("advisories") or []:
            console.print(f"  {item['code']}: {item['detail']}", highlight=False, markup=False)
    else:
        console.print(f"REFUSED {args.baseline} -> {args.target}", highlight=False, markup=False)
        for item in row["refusals"]:
            console.print(f"  {item['code']}: {item['detail']}", highlight=False, markup=False)
    if not row["ok"]:
        raise SystemExit(1)


__all__ = ["add_signed_promote_args", "cmd_signed_promote"]
