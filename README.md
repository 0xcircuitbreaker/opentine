<p align="center">
  <img src="https://raw.githubusercontent.com/0xcircuitbreaker/opentine/main/docs/assets/opentine-logo.svg" alt="OpenTine" width="120" />
</p>

<h1 align="center">OpenTine</h1>

<p align="center">
  <strong>Git for agent runs: record, verify, fork, compare, attest, and synchronize execution history.</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/opentine/"><img src="https://img.shields.io/pypi/v/opentine?color=d4a574" alt="PyPI" /></a>
  <a href="https://github.com/0xcircuitbreaker/opentine/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-d4a574" alt="License" /></a>
  <a href="https://github.com/0xcircuitbreaker/opentine/actions"><img src="https://img.shields.io/github/actions/workflow/status/0xcircuitbreaker/opentine/ci.yml?color=d4a574" alt="CI" /></a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/0xcircuitbreaker/opentine/main/docs/assets/readme-hero-terminal.svg" alt="tine run captures an agent run as a content-addressed graph; tine replay --verify reproduces it with zero structural drift" width="820" />
</p>

A **tine** is the prong of a fork. OpenTine forks agent runs.

Every run becomes a content-addressed graph of model steps, tool calls and
outcomes, each named by its digest. Fork from any step to retry a different way,
compare two runs by what the agent did, and check later that nothing was changed.

- **Install**: `pip install opentine` ([more](#install)).
- **Try it with no API key**: [Quickstart](#quickstart).
- **Use it from an agent over MCP**: [MCP server](#mcp-server).
- **Every command**: [by task](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/COMMANDS.md), or the [full reference](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CLI-REFERENCE.md).
- **Every page**: [docs index](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/README.md).

## Research loops

A loop that changes itself and keeps the better variant can record each step
here and have the keep decision checked later by someone who does not trust the
loop. The pages that cover it:

- [SELF-IMPROVING-LOOPS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/SELF-IMPROVING-LOOPS.md): how promotion, lineage and integrity fit together.
- [REFERENCE-LOOP.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/REFERENCE-LOOP.md): a runnable loop in `examples/reference_loop`, using the public API only.
- [EVALS-PROMOTION.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/EVALS-PROMOTION.md) and [EVAL-PLANS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/EVAL-PLANS.md): signed evals and the promotion test.
- [LINEAGE.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/LINEAGE.md), [INTEGRITY.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/INTEGRITY.md) and [HOLDOUTS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/HOLDOUTS.md): variant history, protected surfaces and sealed holdouts.

## Install

OpenTine supports Python 3.11 through 3.14.

```bash
pip install opentine
```

Provider SDKs are optional extras:

```bash
pip install "opentine[anthropic]"   # or [openai], [google]; Ollama needs no extra
pip install "opentine[mcp]"         # MCP server
pip install "opentine[langchain]"   # live capture for LangChain and LangGraph
pip install "opentine[all,mcp]"     # every provider SDK plus MCP
```

`all` does not include `mcp` or `langchain`. [MODELS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/MODELS.md) covers what each
extra installs, and [docs/DEPRECATION.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/DEPRECATION.md) the old `crypto` and
`compat` extras.

Provider keys come from the environment; `.env.example` lists the variables.

## Quickstart

### A first run with no API key

Save this as `first.py`. It records a small run by hand; no model is called:

```python
from opentine import Run, RunStatus, StepKind

run = Run(model_info="example", user_prompt="What is 6 * 7?")
run.add_step(StepKind.tool, {"name": "calculator", "arguments": {"expression": "6 * 7"}},
             {"result": 42})
run.add_step(StepKind.done, {"text": "6 * 7 is 42."})
run.status = RunStatus.completed
run.save("first.tine")
```

Run it with `python first.py`, then look at what it made:

```bash
tine show first.tine                                    # the run tree
tine verify first.tine                                  # recompute the digest
tine fork first.tine --from-step 0 --save retry.tine    # branch after the first step
tine diff first.tine retry.tine                         # compare the two
tine replay first.tine --verify                         # check that it reproduces
```

Already use Claude Code, Codex, Gemini CLI or Qwen Code? Import the newest session
they left on this machine, also with no key:

```bash
tine import latest --from-default-location --save session.tine
tine show session.tine --price
```

### Call a model

`tine run --model` calls a provider straight from the command line and saves the
run. A local server needs no key:

```bash
tine run --model ollama:llama3.1:8b --prompt "Explain the current branch"
export ANTHROPIC_API_KEY=sk-ant-...      # needs the anthropic extra
tine run --model anthropic --prompt "Explain the current branch" --save result.tine
```

Without the extra the first model call raises
`ImportError: pip install opentine[anthropic]`; without a key the command stops
before sending anything and names the variable to set.

`--model` takes `provider` or `provider:model`. The providers are `anthropic`,
`openai`, `google` and `ollama`; the hosted OpenAI-compatible adapters `bedrock`,
`cerebras`, `cohere`, `deepinfra`, `deepseek`, `fireworks`, `glm`, `zai`, `grok`,
`groq`, `hermes`, `huggingface`, `inception`, `kimi`, `meta`, `minimax`,
`ministral`, `mistral`, `nvidia`, `openrouter`, `qwen`, `sambanova`, `stepfun`,
`tinker`, `together`, `upstage`, `vercel` and `xiaomi`; and the local runtimes
`aphrodite`, `docker-model-runner`, `dynamo`, `foundry-local`, `jan`, `koboldcpp`,
`lemonade`, `litellm`, `llama-cpp-python`, `llamacpp`, `llamafile`, `lmdeploy`,
`lmstudio`, `localai`, `mistralrs`, `mlx-lm`, `nvidia-nim`, `ovms`, `sglang`,
`tabbyapi`, `tensorrt-llm`, `tgi`, `unsloth`, `vllm` and `xinference`.
`--base-url` and `--api-key-env` point any of them at another server. See
[MODELS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/MODELS.md) for ports, keys and the Python adapters.

For anything with tools, a budget, or more than one prompt, build the agent
yourself:

```python
from opentine import Agent
from opentine.models.anthropic import Anthropic

agent = Agent(model=Anthropic("claude-sonnet-5-5"))
run = agent.run_sync("Explain the current branch")
run.save("result.tine")
```

[GETTING_STARTED.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/GETTING_STARTED.md) goes on from here to a promoted run in a repository.

## Core verbs

```text
tine run script.py                         Run a Python script and save the Run it builds
tine run --harness codex --prompt P        Record an external agent CLI as a run
tine record -- python my_agent.py          Record a program's model calls through a local proxy
tine import <trace> --save run.tine        Import a trace, a session log or a framework log
tine show <run>                            The run tree (--cost, --price)
tine verify <run>                          Check integrity, and the signature when a key is given
tine fork <run> --from-step 3              Branch after a step (counted from 0)
tine diff <run_a> <run_b>                  Compare two runs step by step
tine replay <run> --verify                 Check that the run reproduces: exit 0 or 1
tine trust sign <run> --key-env TINE_KEY   Sign a run
tine export <run> --output spans.json      Write it back out as OpenTelemetry spans
tine ui                                    Browse runs in a local, read-only page
```

[COMMANDS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/COMMANDS.md) lists the common commands by task, and [CAPTURE.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CAPTURE.md) every
way to capture an agent you already have.

## MCP server

Let an agent query a repository over MCP. Install the extra, then point the
client at the server with an absolute path:

```bash
pip install "opentine[mcp]"
tine init /path/to/project
```

```json
{
  "mcpServers": {
    "opentine": {
      "command": "tine",
      "args": ["mcp", "serve", "--repo", "/path/to/project"]
    }
  }
}
```

This goes in `.mcp.json` for Claude Code, `.gemini/settings.json` for Gemini CLI
and `.cursor/mcp.json` for Cursor; [CLI.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CLI.md#tine-mcp-serve) has the Codex
form and every option.

The server is read-only by default. `--allow-writes` adds the tools that fork,
resume, evaluate and attest. Forks may then write only `experiments/*` refs, and no
option of `tine` lets a model promote a run: text recorded inside a run is
untrusted and could ask for it. To record an MCP session instead, put
`tine mcp-proxy` between the client and the server:

```text
tine mcp-proxy --save mcp.tine -- python my_server.py
```

## Documentation

[docs/README.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/README.md) indexes every page under `docs/`.

Start here:

- [GETTING_STARTED.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/GETTING_STARTED.md): install to a promoted v3 run, one command at a time.
- [CONCEPTS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CONCEPTS.md): the mental model — run graphs, digests, refs, verify/fork/diff.
- [CAPTURE.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CAPTURE.md): capture the agent you already have, and export it back out.
- [API.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/API.md): the public Python surface, one line per name.

Reference:

- [CHANGELOG.md](https://github.com/0xcircuitbreaker/opentine/blob/main/CHANGELOG.md): release-level changes and compatibility.
- [COMMANDS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/COMMANDS.md): common commands, grouped by task.
- [MODELS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/MODELS.md): providers, adapters and local servers.
- [SPEC.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/SPEC.md): the normative, byte-level format specification — written for someone implementing a reader, writer or verifier in another language.
- [DEPRECATION.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/DEPRECATION.md): the deprecation policy — old formats stay readable for ever; writer windows, wire negotiation, and how a CLI flag, exit code, `--json` shape or SPEC MUST may be deprecated.
- [conformance/](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/conformance/README.md): 1166 runnable conformance vectors for that specification, language-neutral, with a stdlib-only runner and an ~80-line adapter contract.
- [SECURITY_MODEL.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/SECURITY_MODEL.md): trust, redaction, signing, and remote security.
- [SUPPORT.md](https://github.com/0xcircuitbreaker/opentine/blob/main/SUPPORT.md): supported runtimes and support levels.
- [TROUBLESHOOTING.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/TROUBLESHOOTING.md): common install, provider, and verification failures.
- [CONTRIBUTING.md](https://github.com/0xcircuitbreaker/opentine/blob/main/CONTRIBUTING.md): dev setup, the gate list, and the standing rules.

## How it works

<p align="center">
  <img src="https://raw.githubusercontent.com/0xcircuitbreaker/opentine/main/docs/assets/readme-run-tree.svg" alt="OpenTine run tree: fork, retry, and verify without losing provenance" width="820" />
</p>

OpenTine has two surfaces, and keeps them separate on purpose:

- A portable `*.tine` **file** holds one run. Files are written in format v5 since
  0.42, which needs opentine 0.40 or newer to read. `tine --writer-format 4 ...`
  writes v4 for 0.26 to 0.39, and `tine --writer-format 2 ...` (or
  `OPENTINE_FORMAT=2`) the deprecated v2. Every older file (v1, v2, v4) stays
  readable and verifiable, and no read rewrites it; `tine migrate FILE` writes
  an upgraded copy beside the original.
- A `.tine/` **repository** stores verified v3 `blob`, `event`, `run`,
  `attestation` and `annotation` objects, refs, reflogs, packs and indexes. It
  compares agent behaviour semantically and never line-merges transcripts.

Files and repositories are compressed by default: about 5x smaller for files on
real sessions, and about 18x after `tine repo storage gc`. Object ids, digests and
signatures cover the uncompressed bytes. Python 3.14 reads and writes zstd; on
3.11 to 3.13 `pip install "opentine[zstd]"` adds it, and zlib is used otherwise.
`tine --no-compress` (or `OPENTINE_COMPRESS=0`) writes plain files.

See [CONCEPTS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CONCEPTS.md) for the model and [TINE_FORMAT.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/TINE_FORMAT.md) for the formats.

## Verify without OpenTine

One file, standard library only, re-checks digests, signatures, evidence folders
and dataset roots. Copy it from this repository:

```text
python3 -I docs/conformance/minimal_verifier.py artifact run.tine   # no opentine needed
```

It reads every format `tine` writes and runs on Python 3.11 or newer. A
zstd-compressed file needs Python 3.14: on an older Python, write the file plain
first with `tine repo storage compress run.tine --decompress`.
[SPEC.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/SPEC.md) Part 8 describes each check, and
[COMMANDS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/COMMANDS.md#verify-offline-and-hand-over-evidence) the offline reports, evidence
folders and audit kits `tine` itself writes.

## Cost and model support

OpenTine records `(provider, model, usage)` on every step as opaque data. A
provider it has never heard of still gives a complete, verifiable run. Dollars come
afterwards, from a signed catalog, and inference never looks a price up live:

```bash
tine show run.tine --cost                   # the cost recorded at capture time
tine show run.tine --price                  # worked out now from the recorded usage
tine show run.tine --price --at 2026-07-15  # with the prices of that day
```

A step no price card covers is reported `unknown`, never as free, and a local
runtime is `unmetered`. A total is an estimate, not an invoice. The adapters are a
convenience: `tine import --format otel-json` takes a trace from any stack with no
adapter, no key and no price card. See [PRICING.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/PRICING.md) and
[CONCEPTS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CONCEPTS.md#the-model-agnostic-core).

## V3 repository

```bash
tine init .
tine repo migrate --to-v3 result.tine --repo . --ref heads/main
tine repo log heads/main --repo .
tine repo fork heads/main --from-event event:sha256:... --ref heads/alt --repo .
tine trust promote heads/alt --name released --repo .
tine repo storage fsck --repo .
```

Refs move by compare-and-swap, and `fsck` recomputes every id. Redaction happens
before hashing. Attestations can be signed, and `tine repo verify` turns one into a
release gate. In Python:

```python
from opentine import Recorder, Repo, TraceEvent

repo = Repo.init(".")
recording = Recorder.start(repo, ref="heads/main")
recording.append(
    TraceEvent(
        kind="model", timestamp=0, trace_id="trace", span_id="model-1",
        model="kimi-k3", inputs={"prompt": "hello"}, outputs={"text": "hi"},
    )
)
run_id = recording.finalize()
evaluation = recording.evaluate({"quality": 0.9}, evaluator="judge")
recording.promote("production")
```

See [REPOSITORY.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/REPOSITORY.md) for objects, packs, signing, the MCP tool map and migration.

## Git for agent runs

```text
tine repo integrate git install-hook [--global] [--push [--strict]]  Add Tine-Run trailers to commits made by recorded runs
tine repo integrate git note <commit> [run...]        Record runs on a commit under refs/notes/tine
tine log --commit <sha> | --pr <n>                    The runs behind a commit or a GitHub PR
tine agent blame src/app.py:42 [--git]                Which run, step, model and tool call wrote a line
tine bisect start <bad> <good> [--runs ...|--steps <run>]
tine bisect run --eval "pytest -q"                    Find the first bad run or step (or --score NAME>=X)
tine share remote add origin https://host/v1/tenants/TENANT  Named remotes; fetch/push/pull accept the name, push --all
tine share pull origin                                Fetch and fast-forward only
tine repo branch [-d] <name> [run]                    Branches are heads/* refs
tine tag <name> [run] [-s]                            Tag a run; -s signs it; tine trust verify-tag <name>
tine repo reflog [ref] / tine repo reset <ref> <run>  Every ref move is recorded and recoverable
tine repo config --list / alias.<name>                Porcelain settings, aliases and hooks (trust-gated)
tine log --graph --all --oneline                      The fork tree with model, status and cost
tine fork <run> --onto <model>                        Fork a run onto another model
tine cherry-pick <run>:<step> --onto <run>            Copy one step (counted from 1) onto another run
tine fan-out <run> --vary model=a,b -- CMD ...        Fork N ways from one step, run them concurrently
tine run --parallel 4 --harness codex --prompt P      Run one invocation N times at once (--jobs, --budget)
tine repo worktree add <path> <ref> [--git]           An isolated directory per branch; list, remove NAME|PATH, prune
tine fleet up fleet.toml --trust                      Run a declared fleet (fan-out or supervisor/workers)
tine fleet status|stop|cost <id>                      Members, a stop that kills every process tree, cost
tine fleet record run.tine --key-file k --output rec.json  A run's fleet record, signed (--attest: in-toto fleet/v1)
tine fleet resume|logs|send <id>                      Resume unfinished members, read output, steer one
tine task add|claim|heartbeat|done|list [--remote R]  Leases with fencing tokens, local or on tine serve
tine dataset add d.jsonl --from-run <run> --expected X  Build an eval dataset (import/export JSONL or HF)
tine eval run d.jsonl --scorer exact --key-file k --output ev  Score every item; one signed verdict each
tine eval verify ev / tine eval compare a b            Verify verdicts offline; diff two evals
```

`.tineignore` in a workspace drops paths from the captured diff, or replaces
their content with `redact:<glob>`. Aliases, client hooks
(`.tine/hooks/{pre-record,post-run,pre-push,post-fetch}`) and remote token files
only take effect after `tine repo config --trust` on this machine, so a cloned
repository never runs anything.

To import every finished Claude Code, Codex and Gemini CLI session into a
repository automatically:

```bash
tine init ~/agent-runs
tine repo integrate hook install --global --repo ~/agent-runs  # --dry-run to preview
```

[COMMANDS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/COMMANDS.md#capture-every-agent-session-automatically) covers the hook, the
Claude Code plugin, rewinding files and pushing runs beside the code.

## Harnesses and tools

<p align="center">
  <img src="https://raw.githubusercontent.com/0xcircuitbreaker/opentine/main/docs/assets/readme-harnesses.svg" alt="An agent task runs through a harness (claude-code, codex, gemini, cursor, kimi-code, generic and 19 more) or an SDK (anthropic, openai, google, ollama) into a portable .tine file and .tine/ repository, which then supports replay --verify, fork and resume, repo-diff and repo-search, attest and promote" width="820" />
</p>

```bash
tine repo integrate harnesses --installed  # which agent CLIs are here, and what a run of each records
tine run --harness gemini --prompt "Inspect this repo" --save run.tine
tine run --harness qwen-code --prompt "Summarize README.md" --save run.tine
tine run --harness generic --harness-command "agent run" --prompt "Fix tests"
```

25 harnesses ship: `claude-code`, `codex`, `gemini`, `qwen-code`, `cursor`,
`opencode`, `pi`, `hermes`, `openclaw`, `kimi-code`, `grok`, `goose`, `amp`,
`droid`, `copilot`, `auggie`, `cline`, `qoder`, `continue`, `openhands`, `vibe`,
`aider`, `crush`, `kiro`, and `generic` for anything else. Each catalogued CLI
runs in its documented JSON mode, so its runs record the real model, token
usage, tools and the CLI's own cost where it reports them, and `tine pricing reprice` can
re-price them. Sessions an agent CLI already ran on its own import after the
fact: `tine import --from-default-location` lists the newest Claude Code,
Codex, Gemini CLI and Qwen Code sessions, and
`tine import latest --from-default-location --save run.tine` records one.

Each harness, its limits and what it records is in
[CAPTURE.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CAPTURE.md#5-live-capture-agent-clis).

## Security

Filesystem, network, shell, Python and harness execution use restrictive
policies, and a model cannot override them through tool arguments. Harnesses do not
inherit the parent environment by default. Timeouts and output caps are resource
limits, not an OS sandbox. Redaction is typed and path-aware, but no automatic
redactor can prove that free text holds no secret: review a run before you share
it. See [SECURITY_MODEL.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/SECURITY_MODEL.md).

## Self-hosted remote

```bash
export TINE_REMOTE_TOKEN="$(openssl rand -hex 32)"
export TINE_KMS_KEY="$(openssl rand -base64 32)"
tine repo serve --root /srv/opentine --tenant team --cert cert.pem --key-file key.pem
```

The client sends the same `TINE_REMOTE_TOKEN` and names the same tenant. The server
serves `default` unless `--tenant` says otherwise, and answers 404 for any other:

```bash
tine share push https://runs.example --tenant team --repo .
tine share clone https://runs.example ./clone --tenant team
```

TLS is required unless you pass `--insecure-dev`, which binds loopback only
(`--insecure-dev-any-host` to override). Objects are encrypted at rest and the audit
log is an HMAC chain: protect the audit key, its checkpoint and your backups. Static
bearer tokens are for development; OIDC, roles, tenants, key providers, retention
and admission policies are pluggable. The bundled server is for development and
small self-hosted installations, not a turnkey high-availability service. See
[REPOSITORY.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/REPOSITORY.md#reference-self-hosted-remote).

## CLI Reference

`tine` ships 106 subcommands; `tine --help` lists the 59 everyday ones and
`tine help --all` lists every one. Each prints its own `--help`, which is
authoritative when a page has drifted. `tine --version` (`-V`) prints the version.

- [COMMANDS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/COMMANDS.md): common commands by task, JSON output, and flags that are easy
  to get wrong.
- [CLI-REFERENCE.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CLI-REFERENCE.md): every subcommand and flag, generated from the parser.
- [CLI.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CLI.md): detailed behaviour, exit codes, and old and new spellings.

Every command takes `--json`. Scripts that always want it can run
`tine config set output.format json` once, or set `OPENTINE_OUTPUT=json`.

## Examples

`examples/` holds runnable scripts. Four of them need no API key, no provider
SDK, and no network, and `tests/test_examples_smoke.py` executes all four on
every test run so they cannot drift from the code:

```bash
python examples/v3_repository.py     # init, record, fork, diff, evaluate, attest, promote, fsck
python examples/otel_interop.py      # OTel GenAI import -> run -> tine export, round-tripped
python examples/forked_debug.py      # fork a failed run past the failure, then pause and resume
python examples/harness_comparison.py # three scripted harnesses under one run format
```

`v3_repository.py` and `otel_interop.py` take an optional output directory; the
other two write into the current directory. The remaining examples —
`cross_model.py`, `demo_research.py`, and `live_demo.py` — call real providers
and need the matching key.

## Comparison

Git stores content-addressed source history. OpenTine stores content-addressed
agent execution provenance: objects are hashed, refs move under compare-and-swap,
and `fsck` recomputes every id. The analogy stops at merge: OpenTine compares
two runs semantically and reports the common ancestor and the divergent steps,
and it never line-merges transcripts.

LangGraph is the closest technical comparison for checkpoint replay and time
travel, but its checkpoints live inside the framework and its checkpointer
rather than in a standalone artifact another tool can read. An OpenTine run is a
portable `.tine` file or a `.tine/` repository with a documented format.

LangSmith is a stronger observability and evaluation product than anything here,
and CrewAI is an agent framework rather than a provenance store; OpenTine tries
to replace neither. It imports from that side of the fence instead:
`opentine.trace.importers` best-effort normalizes serialized LangChain,
LlamaIndex, AutoGen, CrewAI, and OpenAI Agents records, as well as OpenTelemetry
GenAI spans and OTLP/JSON exports, into the same event model, and
`opentine.trace.to_otel_genai` emits GenAI spans back out, so a verified run can
be shipped to whatever observability backend already runs beside it. What
OpenTine adds is the verification and branching layer underneath —
signed artifacts, fail-closed verification, forks, cache replay, semantic diff,
and pinned-catalog cost accounting — with an optional self-hosted remote rather
than a mandatory hosted backend.

## Contributing

[CONTRIBUTING.md](https://github.com/0xcircuitbreaker/opentine/blob/main/CONTRIBUTING.md) is the guide: setup, tests, the standing
rules and the full list of checks to run. The short version:

```bash
git clone https://github.com/0xcircuitbreaker/opentine.git
cd opentine
uv sync --locked --all-extras
uv run pytest tests -m "not live and not live_harness"
```

Report bugs on the
[issue tracker](https://github.com/0xcircuitbreaker/opentine/issues). Report
vulnerabilities through [SECURITY.md](https://github.com/0xcircuitbreaker/opentine/blob/main/SECURITY.md), not a public issue.

## License

Apache-2.0. See [LICENSE](https://github.com/0xcircuitbreaker/opentine/blob/main/LICENSE).
