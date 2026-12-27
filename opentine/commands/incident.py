"""``tine incident record|amend|status|list|rules``: signed incident records (0.96).

``record`` signs an ``opentine.incident/1`` claim (:mod:`opentine._incident`)
with a pinned ``policy`` key: the incident id, when it was discovered (any ISO
8601 instant with an offset, stored as UTC), its severity and categories, a
summary, linked evidence objects of this repository and the jurisdiction
profiles whose deadline rules apply (:mod:`opentine._incident_rules`).
``amend`` signs a new revision that moves ``discovered_at`` and keeps the old
one. ``status`` reports the clocks at ``--at`` (default now); it exits 4 when
the record chain does not verify (no clock is shown then) and, with
``--strict``, 1 when a deadline has elapsed. Nothing is ever filed: the clocks
only say how long remains.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from typing import Any

SCHEMA = "tine-cli-incident/1"
VERBS = ("record", "amend", "status", "list", "rules")


def add_incident_parser(subparsers: argparse._SubParsersAction) -> None:
    from opentine._incident import SEVERITIES
    from opentine._incident_rules import CATEGORIES

    parser = subparsers.add_parser("incident", help="Signed incident records and deadline clocks")
    verbs = parser.add_subparsers(dest="incident_command", required=True)
    rec = verbs.add_parser("record", help="Sign an incident record (files nothing)")
    amend = verbs.add_parser("amend", help="Sign an amendment that moves discovered_at")
    stat = verbs.add_parser("status", help="An incident's history and deadline clocks")
    listing = verbs.add_parser("list", help="Every incident held here")
    rules = verbs.add_parser("rules", help="The jurisdiction deadline rules shipped")
    for verb in (rec, amend, stat):
        verb.add_argument("--id", required=True, metavar="ID", help="Incident id")
    for verb in (rec, amend):
        verb.add_argument("--discovered-at", required=True, metavar="TIME",
                          help="ISO 8601 instant with an offset (stored as UTC)")  # fmt: skip
        verb.add_argument("--key", required=True, metavar="KEY", help="Pinned policy key")
    rec.add_argument("--severity", required=True, choices=SEVERITIES,
                     help="How severe the incident is")  # fmt: skip
    rec.add_argument("--category", action="append", required=True, choices=CATEGORIES,
                     help="A category it falls under (repeatable)")  # fmt: skip
    rec.add_argument("--summary", default="", help="What happened")
    rec.add_argument("--evidence", action="append", default=[], metavar="OID",
                     help="A linked evidence object of this repository (repeatable)")  # fmt: skip
    rec.add_argument(
        "--profile",
        action="append",
        required=True,
        metavar="NAME",
        help="A deadline rules profile (repeatable; see `tine incident rules`)",
    )
    amend.add_argument("--reason", required=True, help="Why discovered_at changes")
    stat.add_argument("--strict", action="store_true", help="An elapsed deadline exits 1")
    for verb in (rec, amend, stat, listing, rules):
        verb.add_argument("--repo", default=".", metavar="PATH", help="Repository")
        verb.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
        verb.add_argument("--json", action="store_true", help="Print a JSON object")


def _rules() -> tuple[dict[str, Any], list[str], int]:
    from opentine import _incident_rules
    from opentine._compliance import NOTICE

    rows = []
    for name in _incident_rules.available():
        data = _incident_rules.load(name)
        rows.append({"profile": name, "title": data["title"],
                     "counsel_review": data["counsel_review"], "rules": data["rules"]})  # fmt: skip
    lines = [NOTICE] + [f"{r['profile']}: {r['title']}" for r in rows]
    return {"notice": NOTICE, "profiles": rows}, lines, 0


def _body(args: argparse.Namespace, repo: Any, now: int) -> tuple[dict[str, Any], list[str], int]:
    from opentine import _incident
    from opentine._compliance import NOTICE

    verb = args.incident_command
    if verb in ("record", "amend"):
        from opentine._key_hygiene import ed25519_private

        key = ed25519_private(args.key)
        if verb == "record":
            if _incident.held(repo).get(args.id):
                raise ValueError(f"incident {args.id!r} exists; use `tine incident amend`")
            claim = _incident.make(args.id, args.discovered_at, now, severity=args.severity,
                                   categories=args.category, summary=args.summary,
                                   evidence=args.evidence, profiles=args.profile)  # fmt: skip
        else:
            ordered, problems = _incident.chain(repo, args.id)
            if problems:
                raise ValueError("; ".join(problems))
            oid, last = ordered[-1]
            claim = _incident.make(args.id, args.discovered_at, now, severity=last["severity"],
                                   categories=last["categories"], summary=last["summary"],
                                   evidence=last["evidence"], profiles=last["profiles"],
                                   previous=last, amends=oid, reason=args.reason)  # fmt: skip
        oid = _incident.record(repo, claim, key)
        return ({"notice": NOTICE, "record": oid, "claim": claim},
                [f"incident {args.id} revision {claim['revision']}: {oid} (nothing filed)"],
                0)  # fmt: skip
    if verb == "status":
        body = _incident.status(repo, args.id, now)
        lines = [NOTICE, *body["problems"]]
        lines += [f"{c['profile']} {c['rule']} ({c['cite']}): {c['status']}"
                  + (f", due {c['deadline']}" if c["deadline"] else "")
                  for c in body["clocks"]]  # fmt: skip
        late = any(c["status"] == "elapsed" for c in body["clocks"])
        code = 4 if not body["ok"] else (1 if args.strict and late else 0)
        return {"notice": NOTICE, **body}, lines, code
    rows = []
    for name in _incident.held(repo):
        body = _incident.status(repo, name, now)
        rows.append({"incident": name, "ok": body["ok"], "revisions": len(body["revisions"]),
                     "clocks_from": body["clocks_from"],
                     "open": sum(c["status"] == "open" for c in body["clocks"]),
                     "elapsed": sum(c["status"] == "elapsed" for c in body["clocks"])})  # fmt: skip
    lines = [f"{r['incident']}: {'ok' if r['ok'] else 'DOES NOT VERIFY'}, {r['open']} open, "
             f"{r['elapsed']} elapsed" for r in rows]  # fmt: skip
    return {"notice": NOTICE, "incidents": rows}, lines or ["no incident records"], 0


def cmd_incident(args: argparse.Namespace) -> None:
    from opentine._incident_rules import RulesError
    from opentine.commands.common import _terminal, console
    from opentine.commands.errors import error
    from opentine.commands.ingest import _now
    from opentine.commands.json import emit
    from opentine.repo import Repo

    try:
        if args.incident_command == "rules":
            body, lines, code = _rules()
        else:
            repo = Repo.open(args.repo)
            body, lines, code = _body(args, repo, _now(args))
    except (OSError, ValueError, KeyError, RulesError) as exc:
        raise error(exc, prefix="incident: ") from exc
    if args.json:
        emit({"command": f"incident {args.incident_command}", "schema": SCHEMA, **body})
    else:
        for line in lines:
            console.print(_terminal(line), markup=False)
    if code:
        raise SystemExit(code)


COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {"incident": cmd_incident}

__all__ = ["COMMANDS", "SCHEMA", "VERBS", "add_incident_parser", "cmd_incident"]
