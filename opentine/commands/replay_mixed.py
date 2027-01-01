"""``tine replay`` mixed-run flags (0.97): serve recorded boundaries, run new code live.

``--serve-recorded model,tool:NAME --live code:PATH`` writes a new run
(:mod:`opentine._mixed_replay`); ``--inject KIND@tool:NAME[~P]`` (repeatable)
injects seeded faults and needs ``--seed N`` or ``--seed-manifest FILE`` (a
signed experiment manifest whose ``seeds`` list holds the seed, which commits it
before the run). ``--check-mixed [SOURCE]`` re-checks a mixed run against its
source (:mod:`opentine._mixed_check`). Exit 0 on a completed run or a clean
check; 1 on a failed run, a refused request (nothing written) or a finding.
"""

from __future__ import annotations

import argparse
import base64
from pathlib import Path
from typing import Any, NoReturn

from opentine.commands.common import BRAND, _find_run, _hex12, _runs_dir, _terminal, console
from opentine.commands.errors import note, run_not_found
from opentine.commands.flags import _require_output_slot, refuse_unhonoured

_MIXED = ("serve_recorded", "live", "inject", "fault_seed", "seed_manifest")
_NOT_MIXED = ("verify", "harness", "inspect", "dry_run", "compare", "prompt",
              "trust_recorded_prompt", "attest", "attest_key", "ignore_cost_drift",
              "min_fidelity")  # fmt: skip


def add_mixed_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--serve-recorded",
        metavar="BOUNDARIES",
        help="Serve model and/or tool:NAME from the recording (a new run)",
    )
    parser.add_argument("--live", metavar="code:PATH", help="Run PATH's run(boundary) live")
    parser.add_argument(
        "--inject",
        action="append",
        default=[],
        metavar="FAULT",
        help="KIND@tool:NAME[~P]: timeout, rate-limit, partial, schema-drift",
    )
    parser.add_argument(
        "--seed", type=int, dest="fault_seed", help="Fault seed, fixed before the run"
    )
    parser.add_argument(
        "--seed-manifest",
        metavar="FILE",
        help="Signed experiment manifest whose seeds commit --seed",
    )
    parser.add_argument("--check-mixed", nargs="?", const="", default=None, metavar="SOURCE",
                        help="Re-check a mixed run against its source")  # fmt: skip


def wanted(args: argparse.Namespace) -> bool:
    flags = (getattr(args, name, None) for name in _MIXED)
    return any(flags) or getattr(args, "check_mixed", None) is not None


def _fail(message: str, code: int = 1) -> NoReturn:
    from opentine.commands.errors import fail

    fail(message, code)


def _seed_source(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    if not args.seed_manifest:
        if args.fault_seed is None:
            _fail("--inject needs a committed seed: pass --seed N or --seed-manifest FILE")
        return args.fault_seed, {"kind": "flag"}
    from opentine import _experiment, _json_shallow

    try:
        doc = _json_shallow.loads(Path(args.seed_manifest).read_bytes())
    except (OSError, ValueError) as exc:
        _fail(f"cannot read --seed-manifest: {exc}")
    if not isinstance(doc, dict) or doc.get("convention") != _experiment.CONVENTION:
        _fail("--seed-manifest is not an experiment manifest")
    reason = _experiment.verify(doc)
    if reason is not None:
        _fail(f"--seed-manifest does not verify: {reason}")
    _seed_signer(doc["signer"])
    seeds = doc.get("seeds") if isinstance(doc.get("seeds"), list) else []
    seed = seeds[0] if seeds else None
    if seed is None or isinstance(seed, bool):
        _fail("the seed is not one the manifest commits")
    if args.fault_seed is not None and args.fault_seed != seed:
        _fail("the seed is not one the manifest commits: a mixed run takes its first seed")
    blob = base64.b64encode(_experiment.dump(doc)).decode("ascii")
    return seed, {"kind": "manifest", "digest": _experiment.digest(doc), "signer": doc["signer"],
                  "manifest_b64": blob}  # fmt: skip


def seed_signer_problem(signer: Any) -> str | None:
    """Why *signer* may not commit a fault seed: it must be a pinned, non-optimizer key."""
    from opentine._key_roles import GUARDED, OPTIMIZER
    from opentine._key_roles_pin import pinned

    store = Path.cwd() / ".tine"
    held = pinned(store if store.is_dir() else Path.cwd()) or {}
    keys = {k for role in GUARDED for k in held.get(role, [])} - set(held.get(OPTIMIZER, []))
    if signer in keys:
        return None
    return "the seed manifest's signer is not a pinned key of the trust bundle (optimizer excluded)"


def _seed_signer(signer: Any) -> None:
    problem = seed_signer_problem(signer)
    if problem is not None:
        _fail(problem)


def _inject(args: argparse.Namespace) -> dict[str, Any] | None:
    from opentine import _mixed_faults as faults

    if not args.inject:
        refuse_unhonoured(args, ("fault_seed", "seed_manifest"), mode="without --inject",
                          hint="The seed only decides injected faults.")  # fmt: skip
        return None
    try:
        specs = [faults.parse_spec(text) for text in args.inject]
        seed, source = _seed_source(args)
        faults.check_seed(seed)
        return {"specs": specs, "seed": seed, "commitment": faults.commitment(seed, specs),
                "seed_source": source}  # fmt: skip
    except faults.FaultSpecError as exc:
        _fail(str(exc))
    return None


def _check(args: argparse.Namespace) -> None:
    from opentine._mixed_check import check, record_of
    from opentine.commands.json import emit
    from opentine.core import Run

    path = _find_run(args.run_id) or run_not_found(args.run_id)
    run = Run.load(path)
    record = record_of(run) or {}
    ref = args.check_mixed or str(record.get("source_run") or "")
    source_path = _find_run(ref) if ref else None
    if source_path is None:
        _fail("the source run of this mixed run is not available; pass --check-mixed SOURCE")
    source = Run.load(source_path)
    problems = check(run, source)
    signer = ((record.get("inject") or {}).get("seed_source") or {}).get("signer")
    if record.get("inject") and seed_signer_problem(signer) is not None:
        problems.append(str(seed_signer_problem(signer)))
    if getattr(args, "json", False):
        emit({"command": "replay-check-mixed", "schema": "tine-cli-replay-check-mixed/1",
              "run": run.id, "source": source.id,
              "ok": not problems, "problems": problems})  # fmt: skip
    else:
        for line in problems:
            note(f"[red]x[/] {_terminal(line)}")
        verdict = "checks" if not problems else f"has {len(problems)} finding(s)"
        console.print(f"[{BRAND}]# Mixed run[/] {_hex12(run.id)} {verdict}")
    if problems:
        raise SystemExit(1)


def cmd_replay_mixed(args: argparse.Namespace) -> None:
    from opentine._mixed_match import Unmatched, parse_serve
    from opentine._mixed_replay import MixedReplayError, run_mixed
    from opentine.core import Run

    refuse_unhonoured(args, _NOT_MIXED, mode="with a mixed replay",
                      hint="A mixed run is a new run, never a replay to verify.")  # fmt: skip
    if args.from_step is not None:
        _fail("--from-step has no effect with a mixed replay: the cut is its served boundaries", 2)
    if args.check_mixed is not None:
        refuse_unhonoured(args, _MIXED, mode="with --check-mixed", hint="It only reads.")
        _check(args)
        return
    if args.mode != "cache":
        _fail("--mode has no effect with a mixed replay; --live names what runs live", 2)
    live = args.live or ""
    if not (args.serve_recorded and live.startswith("code:") and len(live) > 5):
        _fail("a mixed replay needs --serve-recorded BOUNDARIES and --live code:PATH")
    path = _find_run(args.run_id) or run_not_found(args.run_id)
    try:
        serve = parse_serve(args.serve_recorded)
        inject = _inject(args)
        source = Run.load(path)
        mixed = run_mixed(source, live[5:], serve, inject)
    except (MixedReplayError, Unmatched, ValueError) as exc:
        _fail(f"Mixed replay refused: {exc}")
    output = Path(args.save) if args.save else _runs_dir() / f"{mixed.id}.tine"
    _require_output_slot(output, getattr(args, "force", False))
    mixed.save(output)
    _report(args, mixed, output)
    if mixed.status.value != "completed":
        raise SystemExit(1)


def _report(args: argparse.Namespace, mixed: Any, output: Path) -> None:
    record = mixed.metadata["mixed_replay"]
    if getattr(args, "json", False):
        from opentine.commands.json import emit

        emit({"command": "replay-mixed", "schema": "tine-cli-replay-mixed/1", "run": mixed.id,
              "source": record["source_run"],
              "status": mixed.status.value, "path": output.as_posix(), "cut": record["cut"],
              "served": record["served"], "faults": record["faults"],
              "steps": len(mixed.steps)})  # fmt: skip
        return
    from opentine.commands.render import _print_run_tree

    _print_run_tree(mixed)
    console.print(f"[{BRAND}]# Mixed run[/] {_hex12(mixed.id)} served "
                  f"{record['served']} recorded step(s), {len(record['faults'])} fault(s): "
                  f"{_terminal(output.as_posix())}")  # fmt: skip


def step_mark(step: Any) -> str:
    """The ``tine show`` suffix flagging a served or faulted step ('' for neither)."""
    from opentine._mixed_replay import FAULT, SERVED
    from opentine.core import short_id

    info = step.tool_info if isinstance(step.tool_info, dict) else {}
    out = []
    claim = info.get(SERVED)
    if isinstance(claim, dict):
        out.append(f"served from {short_id(str(claim.get('source_step', '?')))}")
    fault = info.get(FAULT)
    if isinstance(fault, dict):
        out.append(f"fault {fault.get('kind', '?')}")
    return f"  [{'; '.join(out)}]" if out else ""


def run_line(run: Any) -> str | None:
    """The ``tine show`` line naming a mixed run's source and cut."""
    record = run.metadata.get("mixed_replay")
    if not isinstance(record, dict):
        return None
    cut = record.get("cut") if isinstance(record.get("cut"), dict) else {}
    serve = ",".join(str(b) for b in cut.get("serve") or [])
    return (f"Mixed run of {record.get('source_run')} (served: {serve}; live: code). "
            "Not a replay; check with tine replay RUN --check-mixed")  # fmt: skip


__all__ = ["add_mixed_args", "cmd_replay_mixed", "run_line", "step_mark", "wanted"]
