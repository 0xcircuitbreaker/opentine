"""``tine export evidence RUN... --output DIR [--key-file KEY]``: a portable evidence folder.

Each run is verified offline (``tine verify --offline --locate`` with the given
``--pubkey``/``--pin``/``--action-policy``) and written beside its report,
timeline, trust material and a chain-of-custody record; see
:mod:`opentine._evidence_export` for the layout and what is deterministic.
``--attestation`` (one run only) and ``--trusted-root`` feed the attestation
checks and are copied into ``trust/`` beside the key and policy. ``--key-file``
takes an Ed25519 key file (``tine keygen``) and signs the custody record.
``--with-verifier`` (0.39) adds ``tine-verify.pyz`` and re-encodes zstd-coded
runs in the archival form, so the folder verifies with nothing but Python.
The command exits 1 when any run fails verification, after writing.

``tine evidence report RUN --format html|pdf -o PATH`` (0.39) writes one run as a
self-contained report; see :mod:`opentine._evidence_report` (canonical HTML) and
:mod:`opentine._evidence_pdf` (the PDF derivative).
"""

from __future__ import annotations

import argparse
import getpass
from pathlib import Path
from typing import Any, NoReturn

from opentine import _safe_write
from opentine.commands.common import _find_run, _terminal, console
from opentine.commands.custody import add_custody_parser, cmd_custody
from opentine.commands.errors import TRUST_REQUIRED, fail, run_not_found
from opentine.commands.hygiene import COMMANDS as HYGIENE_COMMANDS
from opentine.commands.hygiene import add_hygiene_parsers
from opentine.commands.json import emit
from opentine.commands.json_agent import add_json, wants_json
from opentine.commands.report_check import add_report_check_parser, cmd_verify_report
from opentine.commands.timestamp import add_timestamp_parser, cmd_timestamp
from opentine.commands.witness import COMMANDS as WITNESS_COMMANDS
from opentine.commands.witness import add_witness_parsers


def add_evidence_parser(sub: Any) -> None:
    evidence = sub.add_parser(
        "evidence", help="Evidence reports (`tine export evidence` writes the evidence folder)"
    )
    actions = evidence.add_subparsers(dest="evidence_command", required=True)
    export = actions.add_parser("export", help="Write runs, reports, timeline and custody")
    export.add_argument("runs", nargs="+", metavar="RUN", help="Run ids or .tine paths")
    export.add_argument("--out", required=True, metavar="DIR", help="New or empty directory")
    export.add_argument("--sign", metavar="KEY", help="Ed25519 key file: sign custody.jsonl")
    export.add_argument("--pubkey", help="Trusted Ed25519 public key for the run signatures")
    export.add_argument("--pin", action="append", metavar="FINGERPRINT", help="Pinned key")
    export.add_argument("--action-policy", metavar="FILE", help="Action policy to check")
    export.add_argument("--attestation", metavar="FILE", help="in-toto attestation (one run)")
    export.add_argument("--trusted-root", metavar="FILE", help="Sigstore trusted_root.json")
    export.add_argument("--operator", help="Who is exporting (default: the login name)")
    export.add_argument(
        "--with-verifier",
        action="store_true",
        help="Add tine-verify.pyz and re-encode zstd runs in the archival (xz/zlib) form",
    )
    report = actions.add_parser("report", help="Write one run's deterministic HTML/PDF report")
    report.add_argument("run", metavar="RUN", help="Run id or .tine path")
    report.add_argument("--format", choices=("html", "pdf"), default="html",
                        help="html (default) or pdf")  # fmt: skip
    report.add_argument("-o", "--out", required=True, metavar="PATH", help="File to write")
    report.add_argument("--pubkey", help="Trusted Ed25519 public key for the run signature")
    report.add_argument("--pin", action="append", metavar="FINGERPRINT", help="Pinned key")
    report.add_argument("--action-policy", metavar="FILE", help="Action policy to check")
    for verb in (export, report):
        add_json(verb, "what was written (tine-cli-evidence-1)")
    add_timestamp_parser(sub)  # 0.31: evidence's sibling, a token beside the run
    add_report_check_parser(sub)  # 0.39 X22: a signed verify report, checked offline
    add_custody_parser(sub)  # 0.39: chain of custody on opentine-log/1
    add_witness_parsers(sub)  # 0.44: tine trust witness, tine trust scitt (experimental)
    add_hygiene_parsers(sub)  # 0.45: tine redact check, tine doctor


def _fail(message: str) -> NoReturn:
    fail(message)


def _verify_args(args: argparse.Namespace) -> argparse.Namespace:
    return argparse.Namespace(
        pubkey=args.pubkey,
        pin=args.pin,
        action_policy=args.action_policy,
        locate=True,
        strict=False,
        attestation=getattr(args, "attestation", None),
        trusted_root=getattr(args, "trusted_root", None),
    )


def cmd_evidence(args: argparse.Namespace) -> None:
    if args.evidence_command == "report":
        _report(args)
        return
    from opentine._evidence_export import write_evidence
    from opentine._signing_keys import SignatureError, ed25519_private_from_file
    from opentine._verify_chain import _read, build_report
    from opentine._version import __version__

    out = Path(args.out)
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        _fail(f"--output must be a new or empty directory: {out}")
    try:
        key = ed25519_private_from_file(args.sign) if args.sign else None
    except (OSError, SignatureError, ValueError) as exc:
        _fail(f"cannot read --key-file: {exc}")
    sources: list[Path] = []
    for name in args.runs:
        path = _find_run(name)
        if path is None:
            run_not_found(name)
        if any(p.name == Path(path).name for p in sources):
            _fail(f"two runs share the file name {Path(path).name}; export them separately")
        sources.append(Path(path))
    if args.trusted_root and not args.attestation:
        _fail("--trusted-root checks a keyless --attestation; pass one or drop it")
    if args.attestation and len(sources) != 1:
        _fail("--attestation names one run's subject; export that run on its own")
    verify = _verify_args(args)
    runs = [(p, _read(p)[0], build_report(verify, p, str(p)).as_json()) for p in sources]
    trust = {"pubkey.pub": Path(args.pubkey)} if args.pubkey else {}
    if args.action_policy:
        trust["action-policy" + Path(args.action_policy).suffix] = Path(args.action_policy)
    if args.attestation:
        trust["attestation.intoto.jsonl"] = Path(args.attestation)
    if args.trusted_root:
        trust["trusted_root.json"] = Path(args.trusted_root)
    operator = args.operator or _login()
    try:
        result = write_evidence(
            out,
            runs,
            trust_files=trust,
            operator=operator,
            version=__version__,
            signing_key=key,
            with_verifier=bool(getattr(args, "with_verifier", False)),
        )
    except OSError as exc:
        _fail(f"cannot write evidence: {exc}")
        return
    if wants_json(args):
        emit({"command": "evidence", "action": "export", "path": str(out), "runs": result["runs"],
              "signed": bool(result["signed"]), "ok": bool(result["ok"])})  # fmt: skip
    else:
        signed = " (custody signed)" if result["signed"] else ""
        console.print(f"Exported {result['runs']} run(s) to {_terminal(out)}{signed}")
    if not result["ok"]:
        fail("at least one run FAILED offline verification; see verify-report.json")


def _report(args: argparse.Namespace) -> None:
    """0.39: HTML is canonical and byte-deterministic; PDF is a derivative of it."""
    from opentine._evidence_report import evidence, render_html
    from opentine._verify_chain import _read, build_report

    path = _find_run(args.run)
    if path is None:
        run_not_found(args.run)
    path = Path(path)
    checked = build_report(_verify_args(args), path, str(path)).as_json()
    doc = evidence(path, _read(path)[0], checked)
    if args.format == "html":
        body = render_html(doc).encode("utf-8")
    else:
        from opentine._evidence_pdf import PdfUnavailable, render_pdf

        try:
            body = render_pdf(doc)
        except PdfUnavailable as exc:
            fail(exc, TRUST_REQUIRED)
    try:
        _safe_write.write_bytes(Path(args.out), body)
    except OSError as exc:
        fail(f"cannot write {args.out}: {exc}")
    if wants_json(args):
        emit({"command": "evidence", "action": "report", "path": args.out, "format": args.format,
              "bytes": len(body), "ok": bool(checked["ok"])})  # fmt: skip
        return
    console.print(f"Wrote {args.format} evidence report to {_terminal(args.out)}")


def _login() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return "unknown"


COMMANDS = {
    "evidence": cmd_evidence,
    "timestamp": cmd_timestamp,
    "verify-report": cmd_verify_report,
    "custody": cmd_custody,
    **WITNESS_COMMANDS,
    **HYGIENE_COMMANDS,
}

__all__ = ["COMMANDS", "add_evidence_parser", "cmd_evidence"]
