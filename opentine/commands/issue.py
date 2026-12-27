"""``tine issue record|list|sweep`` and ``tine feedback add|import|list`` (0.94).

``issue record --title T (--run RUN... | --cluster ID | --from-feedback) --key-file KEY``
signs an ``opentine.issue/1`` record (:mod:`opentine._issue_record`); with
``--cluster`` the evidence is the cluster's members under ``--k``/``--seed``/
``--backend`` and the recipe is recorded; with ``--from-feedback`` it is every
run with counted feedback (never agent-class) rated at most ``--max-rating``.
``issue sweep --every SECONDS [--now TIME]`` is the scheduled clustering of
:mod:`opentine._issue_sweep`. ``feedback add RUN --rating N`` signs a rating
with the key's own identity class; ``feedback import --serve-root ROOT`` signs
the end-user rows a ``tine serve`` root holds (:mod:`opentine._feedback`).
Both print ``tine-cli-issue/1`` / ``tine-cli-feedback/1`` with ``--json``.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from pathlib import Path
from typing import Any

ISSUE, FEEDBACK = "tine-cli-issue/1", "tine-cli-feedback/1"


def _common(parser: argparse.ArgumentParser, signs: bool) -> None:
    parser.add_argument("--repo", default=".", metavar="PATH", help="Repository")
    parser.add_argument("--json", action="store_true", help="Print a JSON object")
    if signs:
        parser.add_argument("--key", required=True, metavar="KEY", help="Ed25519 private key")
        parser.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")


def add_issue_parsers(subparsers: argparse._SubParsersAction) -> None:
    issue = subparsers.add_parser("issue", help="Signed issue records: what a loop must fix")
    verbs = issue.add_subparsers(dest="issue_command", required=True)
    rec = verbs.add_parser("record", help="Sign an issue from evidence runs or a cluster")
    rec.add_argument("--title", required=True, help="What is wrong")
    rec.add_argument("--run", action="append", default=[], metavar="RUN", help="Evidence run")
    rec.add_argument("--cluster", metavar="ID", help="A transcripts cluster (tc-...)")
    rec.add_argument("--from-feedback", action="store_true", help="Runs with counted feedback")
    rec.add_argument("--max-rating", type=int, default=2, metavar="N",
                     help="With --from-feedback: ratings at most N (2)")  # fmt: skip
    rec.add_argument("--labeller-model", metavar="NAME", help="The model that named the issue")
    rec.add_argument("--labeller-digest", metavar="DIGEST", help="Its sha256: weights digest")
    listing = verbs.add_parser("list", help="Issue records and their verification")
    listing.add_argument("--issue", metavar="ID", help="Only this issue")
    swp = verbs.add_parser("sweep", help="Scheduled clustering of new runs into issues")
    swp.add_argument("--every", type=int, required=True, metavar="SECONDS",
                     help="Do nothing until SECONDS after the last sweep")  # fmt: skip
    swp.add_argument("--min-size", type=int, default=2, metavar="N", help="Smallest cluster (2)")
    swp.add_argument("--now", metavar="TIME", help="The sweep's instant (default: now)")
    swp.add_argument("--state", metavar="FILE", help="State file (REPO/.tine/issues/sweep.json)")
    swp.add_argument("--labeller", metavar="MODULE:ATTR", help="A plugin that names clusters")
    for verb in (rec, swp):
        verb.add_argument("--k", type=int, metavar="N", help="Clusters (default sqrt(n/2))")
        verb.add_argument("--seed", type=int, default=0, metavar="S", help="Seed (default 0)")
        verb.add_argument("--backend", metavar="MODULE:ATTR", help="A pinned local model")
    _common(rec, True), _common(listing, False), _common(swp, True)
    swp.set_defaults(at=None)
    fb = subparsers.add_parser("feedback", help="Signed ratings of runs with an identity class")
    fverbs = fb.add_subparsers(dest="feedback_command", required=True)
    add = fverbs.add_parser("add", help="Rate a run with your key's identity class")
    add.add_argument("run", metavar="RUN", help="The rated run")
    add.add_argument("--rating", type=int, required=True, metavar="N", help="1 (bad) to 5 (good)")
    add.add_argument("--note", default="", metavar="TEXT", help="What was wrong or right")
    imp = fverbs.add_parser("import", help="Sign end-user rows from a tine serve root")
    imp.add_argument("--serve-root", required=True, metavar="DIR", help="The tine serve --root")
    imp.add_argument("--tenant", default="default", help="Tenant (default)")
    flist = fverbs.add_parser("list", help="Feedback with recomputed classes and what counts")
    flist.add_argument("--run", metavar="RUN", help="Only this run")
    _common(add, True), _common(imp, True), _common(flist, False)


def _key(path: str) -> Any:
    from opentine._key_hygiene import ed25519_private

    return ed25519_private(path)


def _at(args: argparse.Namespace) -> str:
    from opentine._issue_sweep import parse_time
    from opentine.promotion import _now

    if args.at is None:
        return _now()
    parse_time(args.at)  # a record time is a real UTC instant, never free text
    return args.at


def _record(args: argparse.Namespace, repo: Any) -> dict[str, Any]:
    from opentine import _issue_record as ir
    from opentine.commands.common import resolve_run

    runs, recipe, source = [resolve_run(repo, r) for r in args.run], None, "runs"
    if args.cluster:
        from opentine import _transcript_corpus as corpus
        from opentine._transcript_cluster import kmeans
        from opentine._transcript_space import Space, load_model

        space = Space(corpus.from_repo(repo), model=load_model(args.backend))
        match = [c for c in kmeans(space, args.k, args.seed)["clusters"] if c["id"] == args.cluster]
        if not match:
            raise ValueError(f"no cluster {args.cluster} at this seed and k")
        runs, source = runs + match[0]["members"], "cluster"
        recipe = {"corpus_digest": space.corpus_digest, "k": args.k, "seed": args.seed,
                  "backend": {n: v for n, v in space.backend().items() if n != "dim"},
                  "cluster": args.cluster}  # fmt: skip
    if args.from_feedback:
        from opentine._feedback import counted

        runs += [r["run"] for r in counted(repo) if r["rating"] <= args.max_rating]
        source = "feedback"
        if not runs:
            raise ValueError("no counted feedback at or below --max-rating (agent-class feedback "
                             "never counts)")  # fmt: skip
    labeller = None
    if args.labeller_model:
        labeller = {"model": args.labeller_model, "digest": args.labeller_digest, "plugin": None}
    return ir.record(repo, title=args.title, evidence=runs, key=_key(args.key), at=_at(args),
                     recipe=recipe, labeller=labeller, source=source)  # fmt: skip


def _issue(args: argparse.Namespace, repo: Any) -> tuple[dict[str, Any], list[str]]:
    from opentine import _issue_record as ir

    verb = args.issue_command
    if verb == "record":
        row = _record(args, repo)
        return row, [f"recorded {row['issue']} on {len(row['evidence'])} run(s): {row['record']}"]
    if verb == "list":
        rows = [ir.public(r) for r in ir.issues(repo) if args.issue in (None, r["issue"])]
        lines = [f"{r['issue']} {r['verification']} {len(r['evidence'] or [])} run(s) "
                 f"{r['title']}" for r in rows]  # fmt: skip
        return {"issues": rows}, lines or ["no issues"]
    from opentine._issue_sweep import sweep

    row = sweep(repo, key=_key(args.key), now=args.now or _at(args), every=args.every,
                min_size=args.min_size, k=args.k, seed=args.seed, backend=args.backend,
                labeller=args.labeller, state=Path(args.state) if args.state else None)  # fmt: skip
    if not row["due"]:
        return row, [f"not due: the last sweep was at {row['last_at']}"]
    return row, [f"swept {row['runs']} run(s), {row['new']} new: recorded "
                 f"{len(row['recorded'])} issue(s)"]  # fmt: skip


def _feedback(args: argparse.Namespace, repo: Any) -> tuple[dict[str, Any], list[str]]:
    from opentine import _feedback as fb

    verb = args.feedback_command
    if verb == "add":
        from opentine.commands.common import resolve_run

        row = fb.sign(repo, resolve_run(repo, args.run), args.rating, _key(args.key),
                      _at(args), note=args.note)  # fmt: skip
        tail = "" if row["counts"] else " (agent class: listed, never counted)"
        return row, [f"rated {row['run']} {row['rating']} as {row['class']}{tail}"]
    if verb == "import":
        row = fb.import_rows(repo, Path(args.serve_root), args.tenant, _key(args.key), _at(args))
        return row, [f"imported {len(row['imported'])} row(s), refused {len(row['refused'])}"]
    rows = fb.feedback(repo, args.run)
    lines = [f"{r['run']} {r['rating']} {r['class']} "
             f"{'counts' if r['counts'] else 'ignored'}" for r in rows]  # fmt: skip
    return {"feedback": rows, "summary": fb.summary(rows)}, lines or ["no feedback"]


def cmd_issue(args: argparse.Namespace) -> None:
    _run(args, _issue, ISSUE, f"issue {args.issue_command}")


def cmd_feedback(args: argparse.Namespace) -> None:
    _run(args, _feedback, FEEDBACK, f"feedback {args.feedback_command}")


def _run(args: argparse.Namespace, body: Callable, schema: str, command: str) -> None:
    from opentine._key_store import PassphraseUnavailable
    from opentine._signing_keys import SignatureError
    from opentine.commands.common import _terminal, console
    from opentine.commands.errors import error
    from opentine.commands.json import emit
    from opentine.repo import Repo

    try:
        row, lines = body(args, Repo.open(Path(args.repo)))
    except (PassphraseUnavailable, SignatureError, PermissionError, OSError, ValueError,
            KeyError) as exc:  # fmt: skip
        message = exc.args[0] if isinstance(exc, KeyError) and exc.args else exc
        raise error(message, prefix=f"{command.split()[0]}: ") from exc
    if args.json:
        emit({"command": command, "schema": schema, "ok": True, **row})
        return
    for line in lines:
        console.print(_terminal(line), markup=False)


COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {
    "issue": cmd_issue,
    "feedback": cmd_feedback,
}

__all__ = ["COMMANDS", "FEEDBACK", "ISSUE", "add_issue_parsers", "cmd_feedback", "cmd_issue"]
