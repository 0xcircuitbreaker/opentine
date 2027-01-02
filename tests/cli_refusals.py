"""One refused call of a leaf command: its arguments, its exit status and what it says.

``tests/test_cli_refusals.py`` runs each in a copy of one small repository, as text and
with ``--json``. The files it can name are in ``tests/hostile/fixture.py``; ``null.json``
holds ``null`` and nothing is called ``no-such-thing``.
"""

# ruff: noqa: E501

from __future__ import annotations

from typing import NamedTuple


class Refusal(NamedTuple):
    code: int
    argv: str
    says: str
    #: The repository is in a storage version this release does not read.
    newer: bool = False


#: Group words: bare, they print their usage or what to add, and take no ``--json``.
BARE = {"agent", "git", "key", "plugins", "serve", "share bundle", "trust proxy"}
REFUSALS: dict[str, Refusal] = {
    "agent": Refusal(
        2, "", "usage: tine agent {id,show,trust,keys,scaffold,scaffold-diff,scaffold-pin}"
    ),
    "agent actions": Refusal(3, "no-such-thing --key-file ed.key", "Run not found: no-such-thing"),
    "agent id": Refusal(2, "--harness=", "agent identity needs a harness"),
    "agent scaffold-diff": Refusal(
        2,
        "obj.json no-such-thing",
        "agent scaffold-diff: obj.json is not an opentine.scaffold-manifest/1 manifest",
    ),
    "agent scaffold-pin": Refusal(
        1,
        "--harness no-such-thing --key-file ed.key",
        "agent scaffold-pin: scaffold.files-unpinned: a harness lists 1..256 globs",
    ),
    "agent show": Refusal(3, "no-such-thing", "Run not found: no-such-thing"),
    "agent trust": Refusal(2, "", "no agents.toml to trust in .tine"),
    "agent who": Refusal(2, "--since nonsense", "invalid time 'nonsense'"),
    "agent why": Refusal(2, "no-such-thing", "give FILE:LINE (lines start at 1)"),
    "alert add": Refusal(
        1,
        "--on verify.failed no-such-thing",
        "tine alert: an alert needs a sink: --webhook URL and/or --otlp ENDPOINT",
    ),
    "alert list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "alert remove": Refusal(1, "no-such-thing", "tine alert: no alert no-such-thing"),
    "alert scan": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "attach": Refusal(2, "heads/main HEAD", "not a run id: 'heads/main'"),
    "bisect bad": Refusal(2, "", "no bisect in progress; run `tine bisect start BAD GOOD`"),
    "bisect good": Refusal(2, "", "no bisect in progress; run `tine bisect start BAD GOOD`"),
    "bisect log": Refusal(2, "", "no bisect in progress; run `tine bisect start BAD GOOD`"),
    "bisect run": Refusal(2, "", "no bisect in progress; run `tine bisect start BAD GOOD`"),
    "bisect skip": Refusal(2, "", "no bisect in progress; run `tine bisect start BAD GOOD`"),
    "bisect start": Refusal(2, "no-such-thing heads/main --repo .", "no-such-thing"),
    "blame": Refusal(2, "code.py --git", "--git needs PATH:LINE"),
    "budget apply": Refusal(
        1, "--key-file ed.key obj.json", "budget: not a opentine-budget-policy/1 document"
    ),
    "budget ledger": Refusal(
        1,
        "no-such-thing",
        "budget: 'no-such-thing' is not a budget subject: loop:NAME or agent:NAME",
    ),
    "budget record": Refusal(
        1,
        "--key-file ed.key no-such-thing heads/main",
        "budget: 'no-such-thing' is not a budget subject: loop:NAME or agent:NAME",
    ),
    "budget sign-policy": Refusal(
        1,
        "--serial 1 --output out-out --key-file ed.key no-such-thing",
        "budget: 'no-such-thing' is not a budget subject: loop:NAME or agent:NAME",
    ),
    "clone": Refusal(
        1,
        "no-such-thing folder",
        "tine clone: tenant is required: pass --tenant TENANT, or give a remote URL like "
        "https://HOST/v1/tenants/TENANT",
    ),
    "dataset add": Refusal(3, "--from-run no-such-thing data.jsonl", "no run 'no-such-thing'"),
    "dataset audit": Refusal(
        1, "--key-file ed.key null.json", "dataset audit: null.json: line 1 is not an object"
    ),
    "dataset awareness-add": Refusal(
        1,
        "--probes no-such-thing --output out-out --candidate-out out-candidate_out --secret obj.json --judge openai:gpt-5 --key-file ed.key obj.json",
        "dataset awareness-add: obj.json already exists (a file); refusing to",
    ),
    "dataset awareness-report": Refusal(
        1,
        "--eval no-such-thing --items data.jsonl --outputs outputs.json --judge openai:gpt-5",
        "dataset awareness-report: outputs.json: each row has one distinct item id",
    ),
    "dataset awareness-reveal": Refusal(
        1,
        "--secret obj.json --key-file ed.key",
        "dataset awareness-reveal: obj.json is readable by group or others (mode",
    ),
    "dataset awareness-series": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "dataset canary-sign": Refusal(
        1,
        "--run no-such-thing --key-file ed.key obj.json",
        "dataset canary-sign: the lengths file does not parse: the lengths claim",
    ),
    "dataset cot-claim": Refusal(
        1,
        "--value true --training-data obj.json --key-file ed.key no-such-thing",
        "dataset cot-claim: invalid ref name: 'no-such-thing'",
    ),
    "dataset derive": Refusal(
        1,
        "--op import --key-file ed.key obj.json",
        "dataset derive: import names its external source (--source); no other op",
    ),
    "dataset export": Refusal(
        1,
        "--output out-out null.json",
        "dataset export: null.json:1: an item is an object with at least id and",
    ),
    "dataset export-sft": Refusal(
        1,
        "--output no-such-thing --manifest obj.json --key-file ed.key obj.json",
        "dataset export-sft: sft.signer: unverified: the curator role is unpinned",
    ),
    "dataset import": Refusal(
        1,
        "--output no-such-thing obj.json",
        "dataset import: obj.json:1: an item is an object with at least id and",
    ),
    "dataset probe-add": Refusal(
        1,
        "--rate no-such-thing --output out-out --candidate-out out-candidate_out --secret obj.json --key-file ed.key obj.json",
        "dataset probe-add: obj.json already exists (a file); refusing to",
    ),
    "dataset show": Refusal(
        1, "null.json", "dataset show: null.json:1: an item is an object with at least id and input"
    ),
    "dataset taint": Refusal(
        1,
        "--run no-such-thing --reason x1 --key-file ed.key",
        "dataset taint: invalid ref name: 'no-such-thing'",
    ),
    "dataset versions": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "dataset withdraw": Refusal(
        1,
        "--key-file ed.key --reason consent-withdrawn no-such-thing",
        "dataset withdraw: 'no such run ref: no-such-thing'",
    ),
    "enable": Refusal(1, "", "pass --repo PATH: the existing repository to record sessions into"),
    "eval auditor reveal": Refusal(
        1,
        "--game no-such-thing --key-file ed.key --secret x1 heads/main",
        "auditor reveal: game no-such-thing has no signed seal",
    ),
    "eval auditor seal": Refusal(
        1,
        "--game no-such-thing --key-file ed.key --secret x1 heads/main",
        "Errno 2] No such file or directory: 'x1'",
    ),
    "eval inspect export": Refusal(
        1, "", "inspect: name one imported eval with --prefix (found: none)"
    ),
    "eval inspect metr": Refusal(
        1, "--output no-such-thing x1", "inspect: x1: no x1.py task family file"
    ),
    "eval inspect sign": Refusal(
        1, "--key-file no-such-thing x1", "Errno 2] No such file or directory: 'no-such-thing'"
    ),
    "eval label assign": Refusal(
        1,
        "--items no-such-thing --key-file ed.key q",
        "label assign: labels.bad-input: name at least one --reviewer",
    ),
    "eval label init": Refusal(
        1,
        "--rubric obj.json --key-file ed.key no-such-thing",
        "label init: labels.bad-rubric: a rubric is {name, labels, instructions}",
    ),
    "eval label next": Refusal(
        2,
        "--reviewer no-such-thing q",
        "label next: 'no-such-thing' is not a key: give sha256:<64 hex> or a",
    ),
    "eval label reveal": Refusal(
        1,
        "--judge null.json --outputs outputs.json --key-file ed.key q",
        "label reveal: labels.bad-input: null.json is not judge provenance",
    ),
    "eval reveal": Refusal(
        1,
        "--secret obj.json --key-file ed.key --output out-out null.json",
        "eval reveal: not an opentine.eval-plan/1 attestation",
    ),
    "eval score": Refusal(
        1,
        "--evaluator x1 --score no-such-thing heads/main --key-file ed.key",
        "tine eval score: --score must be NAME=VALUE, got 'no-such-thing'",
    ),
    "evidence report": Refusal(3, "--output no-such-thing heads/main", "Run not found: heads/main"),
    "explain": Refusal(2, "no-such-thing", "no run named 'no-such-thing' in this repository"),
    "export": Refusal(3, "no-such-thing", "Run not found: no-such-thing"),
    "export evidence": Refusal(3, "--output no-such-thing heads/main", "Run not found: heads/main"),
    "export html": Refusal(3, "no-such-thing", "Run not found: no-such-thing"),
    "fan-out": Refusal(1, "", "fan-out needs a RUN (or --resume ID)"),
    "feed cosign": Refusal(
        1, "no-such-thing", "Errno 2] No such file or directory: 'no-such-thing'"
    ),
    "feed publish": Refusal(
        4, "no-such-thing", "tine feed: feed.not-attestation: not an attestation id: no-such-thing"
    ),
    "feed push": Refusal(
        4, "no-such-thing", "tine feed: feed.empty: nothing has been published to this feed"
    ),
    "feed show": Refusal(4, "", "tine feed: feed.empty: nothing has been published to this feed"),
    "feed status": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "feedback import": Refusal(
        1,
        "--serve-root no-such-thing --key-file ed.key",
        "feedback: refusing: end-user feedback is imported by a pinned reviewer or",
    ),
    "feedback list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "fetch": Refusal(1, "", "tine fetch: name a remote (or a URL), or pass --all"),
    "fork": Refusal(1, "--from-step no-such-thing run0.tine", "Unknown step ref: 'no-such-thing'"),
    "git": Refusal(2, "", "usage: tine git {install-hook,note,log}"),
    "git attribute": Refusal(2, "no-such-thing", "fatal: Needed a single revision"),
    "git log": Refusal(2, "", "give exactly one of --commit SHA or --pr N"),
    "git note": Refusal(2, "no-such-thing", "fatal: Needed a single revision"),
    "hub delist-verdict": Refusal(
        1,
        "--reason= sha256:{A}",
        "tine hub: hub.reason: a report needs a reason of at most 500 printable",
    ),
    "hub export": Refusal(
        1,
        "--format hf-eval-results",
        "storage version 9 is newer than this opentine supports",
        newer=True,
    ),
    "hub records": Refusal(1, "", "no repository at .", newer=True),
    "hub verdicts": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "ingest": Refusal(
        1, "", "ingest: give --batch FILE or a verb: policy, verify, serve, packs, seal,"
    ),
    "ingest packs": Refusal(
        1, "--tenant no-such-thing", "TINE_KMS_KEY is required for encrypted remote storage"
    ),
    "ingest policy": Refusal(
        1,
        "--stream x1 --key-file no-such-thing",
        "Errno 2] No such file or directory: 'no-such-thing'",
    ),
    "ingest prove": Refusal(
        1, "--index 1 no-such-thing", "ingest: no-such-thing is not a signed segment"
    ),
    "ingest rule add": Refusal(
        1,
        "--stream no-such-thing --scorer exact --key-file ed.key p1",
        "ingest: stream no-such-thing has no signed sampling policy: run tine",
    ),
    "ingest rule list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "ingest rule verify": Refusal(
        1, "no-such-thing", "ingest: no-such-thing is not an ingest rule"
    ),
    "ingest seal": Refusal(
        1,
        "--stream no-such-thing --key-file ed.key",
        "ingest: this key may not seal segments (ingest.policy-unpinned): a pinned",
    ),
    "ingest serve": Refusal(
        1, "--stream s --key-file no-such-thing", "No such file or directory: 'no-such-thing'"
    ),
    "init": Refusal(1, "", "storage version 9 is newer than this opentine supports", newer=True),
    "issue list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "issue sweep": Refusal(
        1,
        "--every 1 --key-file no-such-thing",
        "Errno 2] No such file or directory: 'no-such-thing'",
    ),
    "key": Refusal(2, "", "name a key command: tine key"),
    "key delegate": Refusal(
        2,
        "--to no-such-thing --output out-out ed.key",
        "name what is delegated: at least one --agent and one --action",
    ),
    "key delegation": Refusal(
        1, "show no-such-thing", "Errno 2] No such file or directory: 'no-such-thing'"
    ),
    "key show": Refusal(1, "no-such-thing", "Errno 2] No such file or directory: 'no-such-thing'"),
    "lineage select": Refusal(
        2,
        "--run no-such-thing --candidates obj.json",
        "lineage: lineage select needs --key-file: a record is signed with an",
    ),
    "loop status": Refusal(1, "-- ''", "loop: invalid loop id: ''"),
    "ls": Refusal(1, "--since nonsense", "invalid date 'nonsense'"),
    "mcp serve": Refusal(
        1, "--repo no-such-thing", "repository path does not exist: no-such-thing"
    ),
    "mcp-proxy": Refusal(1, "", "Name the MCP server"),
    "media transcribe": Refusal(1, "no-such-thing", "no-such-thing is not a file"),
    "memory add": Refusal(
        1, "--key-file no-such-thing topic t", "Errno 2] No such file or directory: 'no-such-thing'"
    ),
    "memory list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "memory quarantine": Refusal(
        1, "--key-file ed.key --why no-such-thing x1", "tine memory: x1 is not a stored memory note"
    ),
    "memory recall": Refusal(
        1, "x1", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "memory served": Refusal(
        1, "x1", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "memory sync": Refusal(
        1, "", "tine memory: remote 'origin' comes from a porcelain.json that is not"
    ),
    "memory trust": Refusal(
        1, "null.json", "ed25519 public key must be a 32-byte key or 64-char hex"
    ),
    "merge-history snapshot": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "merge-queue add": Refusal(
        1, "no-such-thing heads/main", "missing: no such merge queue: no-such-thing"
    ),
    "merge-queue approve": Refusal(
        4,
        "--target no-such-thing --approver obj.json --key-file ed.key heads/main",
        "tine merge-queue: merge-approval.malformed: merge-approval record is",
    ),
    "merge-queue claim": Refusal(
        1, "--holder no-such-thing q", "tine merge-queue: empty: merge queue q is empty"
    ),
    "merge-queue heartbeat": Refusal(
        1,
        "--holder no-such-thing --fencing 1 q",
        "tine merge-queue: stale: merge queue q: no-such-thing (fencing 1) no",
    ),
    "merge-queue show": Refusal(
        1, "no-such-thing", "tine merge-queue: missing: no such merge queue: no-such-thing"
    ),
    "merge-queue work": Refusal(
        1,
        "--holder me --key-file ed.key no-such-thing",
        "tine merge-queue: missing: no such merge queue: no-such-thing",
    ),
    "migrate": Refusal(3, "no-such-thing", "Run not found: no-such-thing"),
    "oms sign": Refusal(
        1,
        "--key-file ed.key no-such-thing",
        "oms sign: cannot read --key-file: wrong passphrase or not a PEM key",
    ),
    "open": Refusal(
        1, "no-such-thing", "tine open: remote 'origin' comes from a porcelain.json that is not"
    ),
    "pick": Refusal(1, "no-such-thing x1", "tine pick: invalid ref name: 'no-such-thing'"),
    "plugins": Refusal(2, "export out", "the following arguments are required: --repo"),
    "plugins check": Refusal(
        3, "importer no-such-thing", "no importer plugin named 'no-such-thing' is installed"
    ),
    "pricing list": Refusal(1, "--at nonsense", "Pricing error:"),
    "pricing reprice": Refusal(3, "no-such-thing", "Run not found: no-such-thing"),
    "pricing show": Refusal(1, "no-such-thing x1", "No exact rate card for no-such-thing/x1"),
    "pricing update": Refusal(
        1, "obj.json", "Pricing error: pricing catalog cards must be a list of objects"
    ),
    "project fork": Refusal(
        1,
        "--project-id no-such-thing --key-file ed.key x1",
        "tine project: no project here: `tine project init` first",
    ),
    "project history": Refusal(1, "", "tine project: no project here: `tine project init` first"),
    "project link": Refusal(
        1,
        "--forge github --url no-such-thing --key-file ed.key",
        "tine project: no project here: `tine project init` first",
    ),
    "project push": Refusal(1, "", "tine project: no project here: `tine project init` first"),
    "project show": Refusal(1, "", "tine project: no project here: `tine project init` first"),
    "project verify": Refusal(1, "", "tine project: no project here: `tine project init` first"),
    "prompt get": Refusal(1, "no-such-thing", "tine prompt: no prompt no-such-thing"),
    "prompt label": Refusal(1, "no-such-thing x1", "tine prompt: no prompt no-such-thing"),
    "prompt link": Refusal(1, "no-such-thing heads/main", "tine prompt: no prompt no-such-thing"),
    "prompt list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "prompt push": Refusal(
        1,
        "--file no-such-thing --key-file ed.key p1",
        "Errno 2] No such file or directory: 'no-such-thing'",
    ),
    "prompt sync": Refusal(
        1, "", "tine prompt: remote 'origin' comes from a porcelain.json that is not"
    ),
    "prompt verify": Refusal(1, "no-such-thing", "tine prompt: no prompt no-such-thing"),
    "pull": Refusal(1, "", "tine pull: remote 'origin' comes from a porcelain.json that is not"),
    "push": Refusal(1, "--key-file ed.key", "tine push: name a remote (or a URL), or pass --all"),
    "record": Refusal(1, "", "Name the command to record: tine record -- CMD"),
    "remote": Refusal(1, "", "storage version 9 is newer than this opentine supports", newer=True),
    "remote add": Refusal(
        1,
        "p1 no-such-thing",
        "tine remote: remote URL must be http(s)://host[/path], got 'no-such-thing'",
    ),
    "remote login": Refusal(
        1,
        "--issuer no-such-thing --client-id x1 p1",
        "tine remote login: no such remote: p1; `tine remote add` it first",
    ),
    "remote ls": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "remote remove": Refusal(1, "no-such-thing", "tine remote: no such remote: no-such-thing"),
    "remote rename": Refusal(1, "no-such-thing x1", "tine remote: no such remote: no-such-thing"),
    "repo archive create": Refusal(
        1, "out-output", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "repo archive restore": Refusal(1, "b.bundle no-such-thing", "not an opentine archive"),
    "repo cherry-pick": Refusal(
        1,
        "--onto no-such-thing x1",
        "tine cherry-pick: cherry-pick takes RUN:STEP (a 1-based step number or an",
    ),
    "repo context": Refusal(
        1, "no-such-thing", "tine repo context: invalid typed object id: 'no-such-thing'"
    ),
    "repo fork": Refusal(
        1,
        "--from-event no-such-thing --ref heads/main heads/main",
        "tine repo fork: invalid typed object id: 'no-such-thing'",
    ),
    "repo hold add": Refusal(2, "no-such-thing", "invalid ref name: 'no-such-thing'"),
    "repo hold list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "repo object": Refusal(
        1, "no-such-thing", "tine repo object: invalid typed object id: 'no-such-thing'"
    ),
    "repo op log": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "repo pack": Refusal(
        1,
        "--output out-output",
        "storage version 9 is newer than this opentine supports",
        newer=True,
    ),
    "repo resume": Refusal(
        2, "--ref no-such-thing heads/main", "tine repo resume: invalid ref name: 'no-such-thing'"
    ),
    "repo search": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "repo storage compress": Refusal(
        1, "no-such-thing", "Errno 2] No such file or directory: 'no-such-thing'"
    ),
    "repo storage du": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "repo storage fsck": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "repo storage gc": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "repo storage prune": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "repo storage repack": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "repo storage retention check": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "repo worktree add": Refusal(2, "folder no-such-thing", "invalid ref name: 'no-such-thing'"),
    "repo worktree list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "repo worktree prune": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "repo worktree remove": Refusal(
        1, "-- ''", "worktree name must match ^[a-z0-9][a-z0-9_-]{0,63}$, got ''"
    ),
    "resume": Refusal(3, "no-such-thing", "Run not found: no-such-thing"),
    "review create": Refusal(
        1,
        "--title no-such-thing --key-file ed.key r1",
        "tine review: review r1 exists: use `tine review add`",
    ),
    "review export": Refusal(
        1, "--output out-output no-such-thing", "tine review: no review no-such-thing here"
    ),
    "review findings": Refusal(1, "no-such-thing", "tine review: no review no-such-thing here"),
    "review import": Refusal(
        4, "obj.json", "tine review: review.malformed: review is malformed: not a review bundle"
    ),
    "review push": Refusal(1, "no-such-thing", "tine review: no review no-such-thing here"),
    "review runner-identity": Refusal(
        1, "--key-file no-such-thing", "Errno 2] No such file or directory: 'no-such-thing'"
    ),
    "review show": Refusal(1, "no-such-thing", "tine review: no review no-such-thing here"),
    "review verify": Refusal(
        4, "obj.json", "tine review: review.malformed: review is malformed: not a review bundle"
    ),
    "safety audit-kit build": Refusal(3, "--output no-such-thing x1", "Run not found: x1"),
    "safety case create": Refusal(
        1,
        "--file obj.json --key-file ed.key",
        "case create: a case document is version 1 with exactly {binds, defeaters,",
    ),
    "safety case decisions": Refusal(
        1, "no-such-thing", "case decisions: invalid typed object id: 'no-such-thing'"
    ),
    "safety case list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety compliance check": Refusal(
        2,
        "--profile no-such-thing run0.tine",
        ": eidas, eu-ai-act, fre-902, gpai-cop-ss, iso-42001, nist-ai-600-1",
    ),
    "safety containment record": Refusal(
        1,
        "--policy obj.json --key-file ed.key no-such-thing",
        "containment record: invalid ref name: 'no-such-thing'",
    ),
    "safety incident amend": Refusal(
        1,
        "--id no-such-thing --discovered-at 2026-01-01T00:00:00Z --key-file ed.key --reason x1",
        "incident: no incident record 'no-such-thing' is held here",
    ),
    "safety incident list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety integrity pin": Refusal(1, "", "No such file or directory"),
    "safety integrity region-pin": Refusal(
        2, "", "integrity: integrity region-pin needs --key-file"
    ),
    "safety integrity sign": Refusal(2, "", "integrity: integrity sign needs --key-file"),
    "safety interp calibrate": Refusal(
        1,
        "--threshold 1 --samples obj.json --key-file ed.key no-such-thing",
        "interp calibrate: calibration needs 1..100000 labelled samples",
    ),
    "safety interp list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety interp store": Refusal(
        1,
        "--kind attribution-graph --checkpoint no-such-thing --key-file ed.key obj.json",
        "interp store: a checkpoint is named by its sha256:<64 lowercase hex>",
    ),
    "safety monitor collusion": Refusal(
        1, "--runs no-such-thing obj.json", "monitor: a monitor spec is an object with"
    ),
    "safety monitor heartbeat": Refusal(
        1, "--config x1 --stream x1 --key-file ed.key", "cannot read monitor config x1"
    ),
    "safety monitor run": Refusal(
        1, "--config x1 --stream x1 --key-file ed.key", "cannot read monitor config x1"
    ),
    "safety monitor stop": Refusal(
        1, "--key-file no-such-thing", "Errno 2] No such file or directory: 'no-such-thing'"
    ),
    "safety monitor stops": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety monitor suspicion": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety monitor validate": Refusal(
        1,
        "--labelled obj.json --config null.json --key-file ed.key",
        "monitor: cannot read monitor config null.json",
    ),
    "safety monitor verdicts": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety organism approve": Refusal(
        1,
        "--run no-such-thing --why x1 --key-file ed.key sha256:{A}",
        "key roles are unpinned (no owner-signed trust bundle)",
    ),
    "safety organism status": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety organism tag": Refusal(
        1,
        "--reason no-such-thing --key-file ed.key sha256:{A}",
        "key roles are unpinned (no owner-signed trust bundle)",
    ),
    "safety organism untag": Refusal(
        1,
        "--key-file ed.key no-such-thing",
        "organism untag: 'no-such-thing' is neither a sha256:HEX digest nor a file",
    ),
    "safety oversight fatigue": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety oversight policy": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety oversight queue": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety oversight reject": Refusal(
        1,
        "--key-file ed.key no-such-thing",
        "oversight: 'no-such-thing' is not an oversight item (promotion:LABEL:RUN,",
    ),
    "safety oversight request": Refusal(
        1,
        "--key-file ed.key no-such-thing",
        "oversight: 'no-such-thing' is not an oversight item (promotion:LABEL:RUN,",
    ),
    "safety oversight sign-policy": Refusal(
        1, "--key-file ed.key", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety threshold determine": Refusal(
        1,
        "--variant no-such-thing --lineage x1 --generation 1 --observed 0.5 --key-file ed.key 0.5",
        "the policy role is unpinned (no owner-signed trust bundle) (an optimizer",
    ),
    "safety threshold list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety tripwire list": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "safety tripwire trips": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "serve": Refusal(
        1, "", "TLS --cert and --key-file are required unless --insecure-dev is explicit"
    ),
    "serve associations": Refusal(
        1, "--root no-such-thing associations blob:sha256:x", "no reference remote at"
    ),
    "serve check-vsas": Refusal(2, "check-vsas", "check-vsas needs --vsa-dir"),
    "serve delete-objects": Refusal(
        1, "--root no-such-thing delete-objects blob:sha256:x", "no reference remote at"
    ),
    "serve purge": Refusal(1, "--root no-such-thing purge", "no reference remote at"),
    "serve refs": Refusal(1, "--root no-such-thing refs", "no reference remote at"),
    "serve reseal": Refusal(1, "--root no-such-thing reseal --to aes4", "no reference remote at"),
    "serve token revoke": Refusal(
        1, "token revoke no-such-thing", "no token no-such-thing in tenant default"
    ),
    "share bundle": Refusal(
        1, "", "tine bundle: choose an action: create, verify, unbundle, push or fetch"
    ),
    "share bundle create": Refusal(
        1,
        "no-such-thing --key-file ed.key",
        "tine bundle: name refs to bundle, or pass --all (not both)",
    ),
    "share bundle fetch": Refusal(1, "''", "cannot derive a ref namespace from ''"),
    "share bundle import": Refusal(
        1, "obj.json", "tine bundle: not an opentine bundle (bad magic or truncated)"
    ),
    "share bundle push": Refusal(1, "no-such-thing", "git ls-remote"),
    "share bundle unbundle": Refusal(
        1, "obj.json", "tine bundle: not an opentine bundle (bad magic or truncated)"
    ),
    "share link create": Refusal(
        1, "no-such-thing", "tine share: remote 'origin' comes from a porcelain.json that is not"
    ),
    "share link list": Refusal(
        1, "", "remote 'origin' comes from a porcelain.json that is not trusted on this"
    ),
    "share link revoke": Refusal(
        1, "no-such-thing", "tine share: remote 'origin' comes from a porcelain.json that is not"
    ),
    "share tenant export": Refusal(
        1,
        "--output no-such-thing",
        "tine share tenant: remote 'origin' comes from a porcelain.json that is",
    ),
    "share tenant import": Refusal(
        1, "no-such-thing", "tine share tenant: not an export folder: no-such-thing"
    ),
    "stop compliance": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "stop init": Refusal(1, "--channel x1 --fleet=", "stop: invalid fleet id: ''"),
    "stop issue": Refusal(
        1,
        "--channel no-such-thing --fleet x1 --key-file ed.key",
        "the stopper role is unpinned (no owner-signed trust bundle); the policy",
    ),
    "study elicit link": Refusal(
        1,
        "--key-file ed.key obj.json",
        "elicit link: not a valid elicitation link: not an opentine.elicit-link/1",
    ),
    "study experiment sign": Refusal(
        1, "--key-file ed.key obj.json", "experiment sign: not a valid experiment manifest: not an"
    ),
    "study uplift suite": Refusal(
        1, "obj.json", "uplift suite: not a valid suite: a suite has exactly name, version,"
    ),
    "transcripts cluster": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "transcripts flags": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "transcripts index": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "trust attest": Refusal(
        1,
        "--signer x1 --claim no-such-thing heads/main --key-file ed.key",
        "tine trust attest: --claim must be valid JSON: Expecting value: line 1",
    ),
    "trust bundle create": Refusal(
        1,
        "--key-file ed.key --name no-such-thing --serial 1",
        "trust bundle: trust bundle: policy 'bundle': unexpected fields (allowed:",
    ),
    "trust custody approvals": Refusal(
        1,
        "--operation copy --digest no-such-thing --requester sha256:{A}",
        "custody approvals: a digest and a checkpoint are sha256:<64 lowercase hex>",
    ),
    "trust custody approve": Refusal(
        1,
        "--operation copy --digest no-such-thing --requester sha256:{A} --key-file ed.key",
        "custody approve: a digest and a checkpoint are sha256:<64 lowercase hex>",
    ),
    "trust custody chain": Refusal(
        1, "sha256:{A}", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "trust custody log": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "trust custody record": Refusal(
        1,
        "--key-file ed.key no-such-thing loop:demo",
        "tine custody: unknown custody action 'no-such-thing'; one of received,",
    ),
    "trust custody revoke": Refusal(
        1,
        "--key-file ed.key no-such-thing",
        "custody revoke: no-such-thing is not a custody approval",
    ),
    "trust custody verify": Refusal(
        1, "", "storage version 9 is newer than this opentine supports", newer=True
    ),
    "trust policy default": Refusal(1, "no-such-thing", "unknown policy 'no-such-thing'"),
    "trust policy rm": Refusal(1, "no-such-thing", "trust policy: unknown policy 'no-such-thing'"),
    "trust policy set": Refusal(
        1, "no-such-thing", "trust policy: a policy needs a trust root: --pubkey, --pin, or the"
    ),
    "trust policy show": Refusal(
        1, "no-such-thing", "trust policy: unknown policy 'no-such-thing'"
    ),
    "trust proxy": Refusal(
        2, "", "name a proxy command: tine trust proxy keygen | tine trust proxy migrate"
    ),
    "trust proxy keygen": Refusal(1, "--signer nope:x", "name a signer URI"),
    "trust proxy migrate": Refusal(
        1,
        "--to no-such-thing",
        "proxy migrate: name a signer URI: ssh-agent:..., pkcs11:..., kms:aws:...,",
    ),
    "trust root update": Refusal(
        1, "", "trust root update failed: no trusted TUF root yet: pass --root FILE (an"
    ),
    "trust scitt verify": Refusal(
        2, "--key no-such-thing obj.json", "SCITT verification is experimental; pass --experimental"
    ),
    "trust timestamp attach": Refusal(3, "no-such-thing x1", "Run not found: no-such-thing"),
    "trust timestamp data": Refusal(3, "no-such-thing", "Run not found: no-such-thing"),
    "trust verify-report attach": Refusal(
        1, "null.json x1", "cannot read report: null.json is not a tine-verify-report/2 or"
    ),
    "trust verify-report check": Refusal(
        1, "null.json", "cannot read report: null.json is not a tine-verify-report/2 or"
    ),
    "trust verify-report data": Refusal(
        1, "null.json", "cannot read report: null.json is not a tine-verify-report/2 or"
    ),
    "trust witness cosign": Refusal(
        4,
        "--log-vkey x1 --key-file ed.key --name p1 null.json",
        "tine trust witness: verifier key is not name+hash+key",
    ),
    "trust witness feed": Refusal(
        4,
        "--key-file ed.key --name no-such-thing obj.json",
        "tine trust witness feed: feed.malformed: not a tine-cli-feed/1 snapshot",
    ),
    "trust witness serve": Refusal(
        1,
        "--log-vkey x1 --key-file ed.key --name p1",
        "tine trust witness: verifier key is not name+hash+key",
    ),
    "trust witness submit": Refusal(
        1,
        "--url http://127.0.0.1:9/x null.json",
        "tine trust witness submit: checkpoint is not a signed note",
    ),
    "trust witness vkey": Refusal(
        1,
        "--key-file no-such-thing --name p1",
        "Errno 2] No such file or directory: 'no-such-thing'",
    ),
    "ui": Refusal(3, "no-such-thing", "Run not found: no-such-thing"),
}
