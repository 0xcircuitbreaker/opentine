# Commands by task

Common `tine` commands, grouped by what you want to do. Every flag of every
command is in [CLI-REFERENCE.md](CLI-REFERENCE.md), and `tine COMMAND --help` is
authoritative if this page has drifted. [CLI.md](CLI.md) holds the detailed
behaviour and the old spellings. Commands that work with git (hooks, notes,
blame, bisect, branches, worktrees, fleets) are listed in the
[README](../README.md#git-for-agent-runs).

## Command groups

Porcelain (`tine --help`, first section):

```text
Record       init, run, record, import
Inspect      log, show, diff, search, query, blame, cost, lineage, project
Branch       fork [--onto MODEL], resume, replay, rewind, merge, undo
Sync         push, pull, fetch, clone, remote
Trust        verify, sign, keygen
Evaluate     eval
Setup        enable, disable, doctor, open, help [--all] [COMMAND]
```

Groups (`tine --help`, second section; `tine GROUP --help` lists one):

```text
repo      set up, maintain and integrate a repository (storage, integrate, op, hold, tag, ...)
share     push, fetch, clone, bundle, links, publish, tenant export
trust     sign, attest, timestamp, witness, scitt, keyless, provenance, custody, policy
key       generate, encrypt, show, rotate, revoke, delegate, lint
agent     agent identities, keys, who, actions, touched, audit, experts, why
study     experiment, reproduce, uplift, elicit, trends, sabotage
safety    case, threshold, tripwire, organism, oversight, containment, monitor, incident, ...
export    run exports: slsa, bom, evidence, html, oms, eee, ...
hub       hub listings, federated verdicts and their exports
feed      publish, witness and subscribe to verified-results feeds
plugins, pricing, git
```

Also listed: `ls`, `hook`, `code-graph`, `stats`, `promote`, `fleet`, `budget`,
`custody`, `dataset`, `policy`, `stop`, `fan-out`. The low-level `repo-*` verbs are
hidden `tine repo` members (`tine repo show|diff|fork|resume|search|log|verify`),
shown only by `tine help --all`; the old hyphenated spellings (`repo-show` and
the rest) were removed in 0.99.16.

Named trust policies keep verification flags in one place: store them once with
`tine trust policy set prod --pubkey release.pub`, then `tine verify RUN --policy prod`
(see [SECURITY_MODEL.md](SECURITY_MODEL.md)).

A group spelling is rewritten to the old verb before parsing,
so it takes the same flags and gives the same output and exit code; the old
top-level spellings keep working (deprecated ones print an opt-in notice until
1.0). `tine verify FILE` on a `tine share bundle` file runs
`tine share bundle verify FILE`. The full old -> new table is in
[CLI.md](CLI.md) and `tine help --json` (`aliases`).

## `.tine` files

```text
tine run <script.py>                         Execute a Python script and save the Run it builds
tine run --model anthropic --prompt P        Call a bundled model adapter directly, no script
tine run --harness codex --prompt P          Record an external CLI agent as a run
tine repo integrate harnesses                List agent CLIs --harness can drive, installed ones, fidelity
tine show <run>                              Pretty-print a run tree
tine show <run> --cost                       Show cost, tokens, and budget state as recorded
tine show <run> --price --at 2026-07-15      Re-price a run from the catalog (also prices imports)
tine verify <run>                            Verify integrity, and authenticity when a key is given
tine trust sign <run> --key-env TINE_KEY     Sign an artifact (hmac-sha256 or ed25519)
tine key generate --output key --pub key.pub      Generate an Ed25519 keypair (private key 0600)
tine key generate --hmac --output release.hmac    Generate a 32-byte HMAC key
tine fork <run> --from-step 3                Branch from a step and continue there
tine replay <run> --mode cache               Reuse recorded steps; --mode rerun re-executes
tine replay <run> --verify                   Check the replay reproduces the run: exit 0/1
tine diff <run_a> <run_b>                    Compare two runs step by step; --exit-code for 0/1
tine resume <run>                            Continue a run whose manifest declares resume support
tine repo migrate <run> --in-place           Upgrade an older artifact to format v4
tine log --legacy --tag prod --limit 20      List indexed runs from .tine_runs
tine log --search "tag:prod model:kimi"      Query that index
tine tag <run> --add prod                    Add, remove, or list tags
tine repo storage reindex                    Rebuild .tine_runs/index.json
```

## Agent actions and storage

```text
tine agent who --program rm --by agent,model        Which agents ran a program, grouped
tine agent who --host '*.amazonaws.com' --by agent  Which agents called a host
tine agent who --mcp 'github/create_*' --since 7d   Which agents used an MCP tool
tine agent who --program rm --repo .                 The same over a repository's runs
tine agent actions <run>                            One run's tool calls in order
tine agent touched --path 'src/**/secrets*'         Which agents wrote or deleted a path
tine agent audit --policy agents.toml               Check actions against deny/warn rules; exit 1 on deny
tine agent audit --policy p.toml --require-signed   Also fail unless every run's action manifest verifies
tine agent id --harness claude-code --model M       The agt_ ref an agent records (definition files hashed)
tine agent show <run|agt_ref>                       Identity, trust state and lineage of a run or agent
tine key generate --agent coder                       An agent signing key, kept in the user config dir
tine key rotate --agent coder                       New key; the old one gets not_after=now and endorses it
tine key revoke sha256:... --at 2026-01-01T00:00:00Z  Signatures verified as made after that time fail
tine key delegate boss.key --to coder.pub --agent coder --action Bash --output chain.json  Scoped, expiring authority
tine key delegation verify chain.json --signer coder.pub   Check a delegation chain offline (exit 4 on failure)
tine agent actions <run> --sign --agent coder       Sign the run's actions (tine-actions/1)
tine agent actions <run> --verify --pin sha256:...  Trust state: verified, unsigned, mismatch or unknown-key
tine agent who --lineage agt_... --verified-only    An agent and its subagents, verified runs only
tine repo storage gc                                Pack a repository's objects (about 18x less disk)
tine repo storage repack                            Merge packs into one
tine repo storage du --by run                       Disk usage by kind, run or ref
tine repo storage prune --delete                    Remove unreachable objects (dry run without --delete)
tine repo archive create repo.tine-archive          One compressed file for a whole repository
tine repo storage compress run.tine --decompress    Rewrite .tine files plain (or compressed)
tine export <run> --output spans.json.zst --compress zstd
```

`.tine` files and repositories are stored compressed by default (about 5x
smaller on real sessions; `tine repo storage gc` packs a repository about 18x on disk).
Object ids, digests and signatures stay over the uncompressed bytes. Use
`tine --no-compress` or `OPENTINE_COMPRESS=0` to write the plain form that
releases before 0.11 read. On Python 3.11-3.13, `pip install opentine[zstd]`
enables zstd; zlib is used otherwise.

## Capture every agent session automatically

```text
tine init ~/agent-runs
tine repo integrate hook install --global --repo ~/agent-runs  # --dry-run to preview, --agent to narrow
```

Claude Code, Codex and Gemini CLI then import each finished session into the
repository. `tine repo integrate hook uninstall --global` removes only opentine's hook, and
`tine repo integrate hook status` lists the events each CLI has installed. For Hermes Agent the
installer prints a `config.yaml` snippet instead of editing your YAML.

```text
tine repo integrate plugin export ./opentine-plugin --repo ~/agent-runs  # a Claude Code plugin directory
claude --plugin-dir ./opentine-plugin
```

The plugin bundles the session-end import, `SubagentStart`/`SubagentStop`
hooks that journal subagent ids for `tine import --fleet`, read-only skills, and
a `.mcp.json` that starts opentine's read-only MCP server on the same repository. It is never
written into `~/.claude`. The bundle is machine-local: its hooks name this
Python interpreter and the repository by absolute path (your user name and
directory layout included), and its files are written 0600. Export it on each
machine instead of sharing or publishing it.

## Record model calls, MCP and OpenTelemetry

Record any program's model calls through a local proxy (OpenAI-, Anthropic-,
Gemini-, Azure OpenAI-, DeepSeek- and xAI-style clients that honour their base-URL
variable, such as `OPENAI_BASE_URL`, `GOOGLE_GEMINI_BASE_URL` or
`AZURE_OPENAI_ENDPOINT`). `--upstream NAME=URL` sets where a dialect forwards;
query strings (a Gemini `?key=`) are never recorded:

```text
tine record -- python my_agent.py --task "fix the bug"
tine record --save run.tine -- node agent.js
tine record --upstream azure=https://my-resource.openai.azure.com -- python agent.py
```

Record an MCP session (stdio or Streamable HTTP) by putting `tine mcp-proxy`
between client and server; payloads are redacted before they are stored:

```text
tine mcp-proxy --save mcp.tine -- python my_server.py
```

Receive live OpenTelemetry from any OTLP/HTTP exporter (JSON, or protobuf for
traces and logs, decoded without a protobuf dependency) or, with the
`opentine[grpc]` extra, any OTLP/gRPC exporter; each trace is saved
as a run when its root span ends, after `--otlp-idle` quiet seconds, or on
Ctrl-C. gRPC off loopback needs TLS and a bearer token
([security review](security/otlp-grpc-review.md)):

```text
tine serve --otlp --otlp-port 4318
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 OTEL_EXPORTER_OTLP_PROTOCOL=http/json python my_agent.py
tine serve --otlp --otlp-protocol grpc --otlp-grpc-port 4317
```

## Rewind files

Rewind the files a run changed to how they were after a step. It is a dry run
until `--apply`; only content the run recorded (whole-file writes, and edits
undone exactly) is restored, files it cannot recover are listed with the
reason, and a file you changed since the run is left alone unless `--force`:

```text
tine rewind 3f9c2a@12
tine rewind 3f9c2a@12 --apply
tine rewind run.tine --json
tine rewind heads/main@12 --repo .   # a ref or run of a repository
```

Each file is reported with how it was restored (`mode` in `--json`):

- `exact`: from the file's full original content, which Claude Code and Gemini
  CLI recordings and imports now store once per file before its first edit,
  replayed through the run's edits and checked against every digest recorded
  for them.
- `reconstructed`: from the recorded writes and edits alone, as before; runs
  recorded without originals always take this path.
- `skipped`: cannot be restored safely; the reason is listed. When a stored
  original was unusable (for example, redaction changed it on save, so it no
  longer matches its digest), `fallback` says why, and its redacted text is
  never written to your file.

## Share runs with the code

Make runs travel with the code. With `--push`, a pre-push hook adds the runs
named by `Tine-Run:` trailers in the commits you push to `refs/tine/bundle` on
the same remote; a failure only warns unless `--strict`. Teammates pull them
with `tine bundle fetch`:

```text
tine git install-hook --push --repo ~/runs
git push origin main
tine bundle fetch git@host:team/app.git --as origin --repo ~/runs
```

## Share or browse a run

Share a run as one self-contained HTML page: header, prompt, usage and cost,
then every step with its inputs and outputs folded. It loads nothing from the
network, escapes every recorded string, caps huge fields, and is byte-identical
for the same run, so it can be attached to an issue or archived:

```text
tine export html 3f9c2a -o run.html
tine export html heads/main --open   # a repository ref; --force replaces an existing page
```

Or browse runs interactively with `tine ui`: a read-only viewer served on
127.0.0.1 only (timeline, step details, workspace tree and diff at any step, run
DAG, fleet groups, verification states and file attribution). Every value is
re-redacted before it is served and the page makes no outbound request:

```text
tine ui                 # every run in the runs directory
tine ui 3f9c2a --open   # one run, opened in the browser
```

## Verify offline and hand over evidence

Verify anywhere, offline, and hand over an evidence folder. `--offline` runs
every check that needs no network and states each one's trust basis;
`--locate` says where a broken run broke (or that it cannot tell); a directory
or repository gets one report with a Merkle root; `export evidence` writes the
runs with their reports, timeline, trust material and a signed custody record:

```text
tine verify run.tine --offline --pubkey release.pub --locate --strict
tine verify ./runs --offline --json --report dataset.json
tine export evidence run1.tine run2.tine --output case-42 --pubkey release.pub --key-file me.key
tine evidence report run.tine --format html -o report.html         # deterministic page
python3 -I docs/conformance/minimal_verifier.py artifact run.tine   # no opentine needed
tine export run.tine --format citation --output CITATION.cff        # or --format ro-crate
tine export run.tine --format run-crate                             # Provenance Run Crate
tine safety compliance check run.tine --profile eu-ai-act --repo . --pubkey release.pub  # draft
tine safety audit-kit build run.tine --output kit --zip --pubkey release.pub  # air-gapped audit kit
tine safety audit-kit verify kit.zip                                       # offline re-check
```

`docs/conformance/minimal_verifier.py` re-checks digests, signatures, evidence
folders and dataset roots with the standard library alone (SPEC Part 8). It reads
every format `tine` writes (v1, v2, v4 and v5). It runs on Python 3.11 or newer,
but a zstd-compressed file needs Python 3.14: on an older one, run
`tine repo storage compress FILE --decompress` first.

`--format citation`/`ro-crate` make a run citable by its digest. `tine safety compliance
check` maps a run's evidence onto FRE 902(13)/(14), EU AI Act Art. 12/19/26 and
eIDAS profiles (draft — not legal advice, pending counsel review; see
[compliance](compliance/README.md)).

## Media models

```text
tine media image "a lighthouse at dusk" --output img.png --save run.tine
tine media speech "hello" --model MODEL --output hello.mp3 --save run.tine
tine media transcribe meeting.m4a --save run.tine
```

## Import and export

```text
tine import <trace> --format otel-json --save run.tine
tine import - --format jsonl --repo .                        # stored under runs/<id>
tine import agent.log --format langchain --save run.tine
tine import --from-default-location                             # newest agent-CLI sessions on this machine
tine import latest --from-default-location --save run.tine      # import the newest one
tine import <trace> --format otel-json --price --save run.tine  # price it from the catalog
tine import trajectory.json --format atif --repo .              # Harbor ATIF (v1.0-v1.8)
tine import ~/.local/share/opencode/opencode.db --repo .        # OpenCode sessions (read-only)
tine import session.jsonl --fleet --repo .                      # Claude Code: a run per subagent
tine import trajectory_samples.jsonl --repo .                   # Hermes Agent (FILE::N picks one)
tine import session.log --adapter NAME --repo .                 # an allowlisted AdapterSpec
tine repo integrate harnesses --check                           # check every importer adapter
tine export <run> --format atif --output trajectory.json        # ATIF v1.8
tine export <run> --format agent-trace --output trace.json      # Agent Trace RFC 0.1
tine export <run> > spans.json
tine export <run> --output spans.json
tine export <run> --endpoint http://127.0.0.1:4318              # local OTLP collector
tine export <run> --endpoint https://collector.example/v1/traces
```

`tine import` reads a foreign agent trace — `otel-json` (a complete OTLP/JSON
export document), `otel-spans` (a JSON array of GenAI spans, or one per line),
`otlp-proto` (an OTLP protobuf `ExportTraceServiceRequest`; auto-detected for
`.binpb`/`.pb` files), `otlp-proto-logs` (an OTLP protobuf
`ExportLogsServiceRequest`), `har` (the LLM API calls in a HAR 1.2 archive; headers
and query strings are never read), `jsonl` (OpenTine `TraceEvent` records), or one of `langchain`, `llamaindex`,
`autogen`, `crewai`, `openai-agents` — from a file or `-` for stdin, and records
it as an ordinary run. At least one destination is required: `--save PATH`
writes a portable `.tine` artifact in format v5 (refusing an existing file without
`--force`), `--repo PATH` records it into a v3 repository under a ref of
its own, `runs/<id>` (`--ref` names another ref). `heads/main` is not moved, but the
first import creates it in a repository that has none. Both may be given. It prints the resulting run id.
Importing introduces no format change, and `--ref` is refused without `--repo`.

`tine export` is the other direction: it renders a run as an OTLP/JSON GenAI
document — the exact shape `--format otel-json` imports, so the two round-trip.
With the default `--format otel-json` the document goes to stdout, or to
`--output PATH` (refusing an existing file without `--force`). `--endpoint URL`
POSTs it to an OTLP/HTTP collector instead and implies `--format otlp`, which on
its own falls back to `$OTEL_EXPORTER_OTLP_ENDPOINT`; `/v1/traces` is appended
unless the endpoint already ends there. The push prints a receipt naming the
endpoint, the span count, and the HTTP status, and exits non-zero if the
collector is unreachable or answers anything but 2xx. Spans carry both the
v1.27.0 and the v1.36.0 GenAI content shapes and current-convention usage counters;
cost, which the conventions do not define, rides in `opentine.cost_usd`. Because
a run carries
prompts and completions, a cleartext push is refused unless the endpoint is a
loopback IP (e.g. `127.0.0.1`) or `--allow-insecure` says otherwise — the same
rule the v3 transport verbs apply. `--service-name` sets the `service.name` the spans arrive under.
Exporting is read-only: the artifact is never rewritten.
`--format agent-trace` writes an [Agent Trace](https://agent-trace.dev/) record
of which files the run's tool calls wrote (see [CLI.md](CLI.md#agent-trace-export-019)).

## JSON output

```text
tine show|verify|ls|search|stats|cost ... --json
tine replay <run> --verify --json
tine diff <run_a> <run_b> [--json] [--exit-code]
tine import <trace> [--format FMT] [--save PATH] [--repo PATH] [--price] --json
tine tag <run> [--list] --json
tine pricing list|show|check|update|reprice ... --json
tine repo log|show|diff|search|context|fork|resume ... --json
tine trust attest|promote ... --json
tine eval score ... --json
```

Scripts and agents that always want JSON can set it once:
`tine config set output.format json` (or `OPENTINE_OUTPUT=json`); `--text` then
forces the human rendering for one call. See [CLI.md](CLI.md).

`--json` replaces the rich rendering with exactly one JSON object on stdout;
without it the human rendering is unchanged. Every one of these objects is
written by the single serializer `opentine/commands/json.py:serialize` — keys
sorted, two-space indent, every value passed through `json_safe` — so two
commands cannot disagree about how JSON is spelled, and `tine export` uses the
same function for stdout, `--output`, and the OTLP body it puts on the wire.
The fields of each object are
enumerated in `opentine/commands/json.py` — for the two commands that compare runs
in `opentine/commands/json_flow.py`, for `import` and `tag` in
`opentine/commands/json_surface.py`, and for `pricing` in
`opentine/commands/json_pricing.py` — and are added to but never renamed
within a major version. Five v3 plumbing verbs — `fsck`, `repo object`,
`repo migrate --to-v3`, `fetch`, and `push` — are machine reports with no human rendering
to replace, so they always print bare JSON, with or without `--json`. Their exact bytes predate the shared writer and are pinned by tests, so
they are left as they are rather than reformatted.
`tine tag --json` describes a *listing*: `--list` and
the implicit default (neither `--add` nor `--remove`) emit the same object, and
the mutating path refuses `--json` rather than dropping it. `tine diff` and `tine replay --verify` publish the same
`drift` object (`structural`, `accounting`, `only_source`, `only_replay`) from
one builder. With `--exit-code`, `tine diff` follows `git diff`: **0** when the
runs are identical, **1** when they differ, and never 2 — argparse keeps 2 for a
usage error. Without `--exit-code` a successful comparison always exits 0. A failure that stops the command producing a result prints one
error object and exits non-zero ([CLI.md](CLI.md#errors---json-and-exit-codes-036)); a failure that *is* the result still comes out as the
object — `verify` reports a failed check as `"ok": false` and `cost` a breached
budget as `"over_budget": true`, both exiting 1.

## Pricing catalogs

```text
tine pricing list [--provider P] [--model M] [--at YYYY-MM-DD] [--json]
tine pricing show <provider> <model> [--at YYYY-MM-DD] [--json]
tine pricing check [path] [--allow-unsigned] [--json]
tine pricing update [file-or-https-url] [--output PATH] [--json]
```

All four take `--json`; every payload names the `catalog_id` and `catalog_hash`
it answered from, because a rate only means something against the catalog it
was read out of. A catalog that will not load exits 1.

## V3 repository

```text
tine init [path] [--bare]
tine repo migrate --to-v3 <run.tine> --repo . --ref heads/main [--allow-unverified] \
    [--key-env VAR | --key-file PATH | --pubkey PATH | --trust-embedded-key] [--pin FINGERPRINT]...
tine repo storage fsck --repo . [--shallow]
tine repo log [ref] --repo . [--limit N] [--json]
tine repo show <ref-or-run-oid> --repo . [--json]
tine repo diff <left> <right> --repo . [--exit-code] [--json]
tine repo search [query] --repo . [--limit N] [--min-score S] [--model M] [--json]
tine repo context <event-oid> --repo . [--depth N] [--json]
tine repo fork <ref-or-run-oid> --from-event <oid> --ref REF \
    [--model M] [--prompt P] [--policy JSON] [--repo .] [--json]
tine repo resume <ref-or-run-oid> --ref REF [--repo .] [--json]
tine trust attest <ref-or-run-oid> --signer NAME (--claim JSON | --claim-file PATH) \
    [--key-env VAR | --key-file PATH | --ed25519-key-file PATH] [--key-id ID] [--json]
tine eval score <ref-or-run-oid> --evaluator NAME --score NAME=VALUE... \
    [--key-env VAR | --key-file PATH | --ed25519-key-file PATH] [--key-id ID] [--json]
tine trust promote <ref-or-run-oid> --name NAME [--expected-old OID] [--json]
tine repo verify <attestation-oid|ref-or-run-oid> --repo . \
    [--key-env VAR | --key-file PATH | --pubkey PATH | --trust-embedded-key] \
    [--pin FINGERPRINT]... [--require-signature] [--signer NAME]... [--claim JSON] [--json]
tine repo object <object-id> --repo . [--resolve-blobs]
tine repo pack --repo . --output run.pack [object-id ...]
```

The repository verbs live under `tine repo`, because the plain names `show`,
`search`, `diff`, `fork`, `resume` and `verify` also work on `.tine` files. The two
are different stores: `tine fork` branches a `.tine` file, `tine repo fork` branches
a run object and moves a repository ref.

`tine repo migrate --to-v3` takes a `.tine` file in any format OpenTine writes
(v2, v4 or the default v5). `tine record --repo . -- CMD` stores the recorded
run in the repository as well when you add `--ref REF`, and moves REF to it.

## Self-hosted remote

```text
tine repo serve --root DIR [--tenant T] --cert cert.pem --key-file key.pem [--insecure-dev] [--writer-promotes]
tine repo serve --root DIR [--tenant T] refs | delete-ref NAME [--expect OID] | associations OID
tine repo serve --root DIR [--tenant T] delete-objects OID... [--from FILE|-] [--dry-run]
tine repo serve --root DIR [--tenant T] purge [--grace-seconds N] [--dry-run]
tine repo serve --root DIR [--tenant T] check-vsas --vsa-dir DIR (--pubkey FILE ... | --vsa-signing-key FILE) [--output NEWDIR --key-file KEY]
tine share fetch <remote> --repo . [--tenant T] [--token-file PATH] [--ref R] [--depth N]
tine share push <remote> --repo . [--tenant T] [--token-file PATH] [--ref R] [--remote-ref R]
tine share clone <remote> <path> [--tenant T] [--token-file PATH] [--ref R] [--depth N]
```

With a static token the server serves one tenant, `default` unless `--tenant` (or `TINE_REMOTE_TENANT`)
names another. A client that asks for a tenant the server does not serve gets
HTTP 404, so pass the same `--tenant` on both sides.

## Flag details that are easy to get wrong

- `--from-step` accepts a decimal step index, a full step id, or a unique
  step-id prefix. It counts from 0, so the first step is `0`. `tine cherry-pick RUN:STEP`
  and `tine fork RUN --onto MODEL --from-step N` count from 1, so the first step is `1`;
  `tine cherry-pick` also takes an event id.
- `--save PATH` chooses the output file. `run`, `fork`, and `replay` otherwise
  write `.tine_runs/<run-id>.tine`; `fork` and `replay` refuse to overwrite an
  existing `--save` destination unless `--force` is passed, and `keygen --force`
  overwrites an existing key file.
- `tine replay --verify` writes nothing unless `--save` names a destination: it
  replays into a temporary directory, reads the artifact back, derives the
  replay a second time from the source file, and compares. It exits 0 when the
  replay is reproduced and 1 on drift or a source that will not load;
  `--ignore-cost-drift` lets cost/usage/billing differences alone still pass,
  while structural drift always fails. `--inspect` previews exactly the steps
  the replay retains — the ancestors of `--from-step`, the same slice `--verify`
  expects. With `--harness` the run is re-executed twice and the two artifacts
  compared, which is how a nondeterministic agent is caught.
- `tine repo migrate` only previews unless `--in-place` or `--save` is given, and it
  drops any existing signature, so re-sign after migrating. Its single `--force`
  does two jobs: it overwrites an existing `--save` destination, and it waives
  the refusal to migrate a source whose integrity digest already failed.
- `tine trust sign` spells the destination guard `--overwrite`, not `--force`. Its
  separate `--force` waives the pre-sign integrity refusal, so it can produce a
  valid signature over a body that already failed verification.
- `tine verify` fails closed as soon as any of `--key-env`, `--key-file`,
  `--pubkey`, `--require-signature`, `--trust-embedded-key` or `--pin` is
  present. With none of them it checks the integrity digest only, and says so
  when the artifact is signed.
- `tine search` understands `tag:`, `model:`, `status:`, `cost:`, `after:`, and
  `before:` predicates plus free text. `model:` matches a substring of the model
  id, `status:` is exact, and `cost:` accepts `>`, `>=`, `<`, `<=`, and
  `min..max`. `tine ls` exposes the same filters as flags, with `--since` and
  `--until` for the date bounds.
- `tine ls`, `tine search`, `tine tag`, and `tine repo storage reindex` read the legacy file
  index under `.tine_runs`, not a v3 repository.
