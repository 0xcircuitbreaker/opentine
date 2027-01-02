# Capture the agent you already have

You do not have to rewrite an agent to put it under provenance. Every on-ramp
below produces the same thing — a run of `TraceEvent`s, content-addressed, that
`tine show`, `tine repo diff`, `tine replay --verify`, and `tine export` all
understand.

Advanced verbs appear here in their 0.16 group spelling (`tine repo …`, `tine share …`,
`tine trust …`, `tine agent …`); the older top-level spellings such as `tine fsck` or
`tine promote` still work unchanged. The full mapping is in [CLI.md](CLI.md).

| Your situation | The on-ramp | Timing |
|---|---|---|
| Anything emitting OTel GenAI spans | `tine import --format otel-json` | after the fact |
| A serialized framework log | `tine import --format langchain\|llamaindex\|autogen\|crewai\|openai-agents` | after the fact |
| Your own event stream | `tine import --format jsonl`, or `Recorder` in Python | either |
| LangChain / LangGraph | `OpenTineCallbackHandler` | **live** |
| An agent CLI (codex, claude-code, …) | `tine run --harness <name>` | **live** |
| A single model call | `tine run --model <provider>[:model]` | **live** |
| A local OpenAI-compatible server | `tine run --model vllm\|lmstudio\|sglang\|…` | **live** |
| Getting it back out | `tine export` | — |

## 1. OpenTelemetry GenAI: the universal path

This is the one that generalizes, and it is the model-agnostic on-ramp: it needs
no OpenTine adapter, no provider key, and no rate card. OpenTine reads the
OpenTelemetry GenAI semantic conventions directly, so a producer of GenAI spans
is a supported source with OpenTine never present at runtime:

- native OpenTelemetry GenAI instrumentation,
- **OpenLLMetry** (Traceloop) instrumentations,
- **OpenInference** (Arize) instrumentations,
- anything a collector already receives, dumped with the file exporter.

Two formats read that world:

```bash
# One complete OTLP/JSON export document (a resourceSpans envelope),
# a {"spans": [...]} wrapper, or a single span object.
tine import trace.json --format otel-json --save run.tine

# A JSON array of GenAI span objects, or one span per line.
tine import spans.jsonl --format otel-spans --repo .
```

Message content is not spelled the same way by any two producers, so the
importer reads **four** shapes, in this order per side — a span carrying its
prompt one way and its completion another still gets both:

1. the classic v1.27.0 attributes `gen_ai.prompt` / `gen_ai.completion`;
2. GenAI span events and log records — `gen_ai.system.message`,
   `gen_ai.user.message`, `gen_ai.assistant.message`, `gen_ai.tool.message`, and
   `gen_ai.choice` — read from `events`, `logs`, or `logRecords`;
3. the structured v1.36.0 arrays `gen_ai.input.messages` /
   `gen_ai.output.messages`;
4. flattened indexed attributes: OpenLLMetry's `gen_ai.prompt.{i}.*` /
   `gen_ai.completion.{i}.*`, then OpenInference's `llm.*_messages.{i}.*`.

Everything collapses to one `{"messages": [{"role", "content"}, …]}` shape, and
anything the readers do not claim stays on the event's attributes rather than
being dropped.

The importer also accepts camelCase and snake_case span keys and decodes typed
`AnyValue` attributes. Every `gen_ai.usage.*` counter is preserved — input,
output, cache read, both cache-write TTLs, reasoning, and total — so a cached,
reasoning step keeps its numbers. Both readings in the wild are understood: the
current conventions' `gen_ai.usage.cache_read.input_tokens`,
`cache_creation.input_tokens` / `cache_write.input_tokens` and
`reasoning.output_tokens` are sub-counts *included in* `input_tokens` /
`output_tokens`, and are subtracted back out so a cached token is billed at the
cache rate; the older `cache_read_input_tokens`-style spellings (what OpenTine
itself exported through 0.8.1) are exclusive buckets and are read as such. An
`invoke_agent` / `create_agent` / `invoke_workflow` span becomes a `subagent`
step: its counters aggregate the model calls beneath it, so pricing it as well
would bill them twice. Only when no span beneath it reports usage — a remote
agent — is it billed as the model call it is. `gen_ai.system` / `gen_ai.provider.name` is
read onto the step as its `provider`, so an imported trace carries the identity
half of its cost and can be priced afterwards — `--price` on the import, or
`tine pricing reprice <run>` at any later date. Span links become causal edges;
`parentSpanId` becomes the parent edge.

`SOURCE` may be `-` to read stdin, so a collector export can be piped straight
in:

```bash
cat otel-dump.json | tine import - --format otel-json --repo .
```

At least one destination is required. `--save PATH` writes a portable v2 `.tine`
artifact and refuses an existing file without `--force`; `--repo PATH` records
into a v3 repository, under a ref of the run's own ([below](#where-an-import-is-stored)).
Both may be given. `--ref` without `--repo` is refused rather than ignored.

### Where an import is stored

Each imported run gets the ref `runs/<id>`, `<id>` being the 64 hex digits of its
run id, and the command prints it. `heads/main` is not moved: an imported trace is
somebody else's run, not the next version of yours. Pass the ref anywhere a ref is
taken (`tine repo show`, `tine log`, `tine repo diff`, `tine push --ref`).

- **The first import.** If the repository has no `heads/main`, it starts at the
  imported run and the output says so. Commands default to `heads/main`, so a new
  repository would otherwise look empty after an import. Later imports leave it.
- **Another ref.** `--ref heads/NAME` stores the run there instead. A ref that
  already holds a run moves only when the import continues that run, for example
  the same session after it grew. Anything else needs `--force`.
- **The same session again.** The run already stored, under whatever ref, is kept,
  nothing new is written, and the output says `this session was already imported`
  (`already_imported` in `--json`). A session first imported onto `experiments/NAME`
  therefore stays an experiment. If the stored run is lost or damaged, the import
  stores it again. A session
  that grew is a new run under its own ref and the earlier one stays; a sum over
  both should use `unique_steps` ([QUERY.md](QUERY.md)). To follow one growing
  session on one ref, for example from cron, import it with `--ref heads/NAME`.
- **A run holds at most 3,000 events.** A plain import of a larger Claude Code session
  keeps the session's own events and the subagents that fit, those that started first;
  `tine import` prints how many it left out, with their calls and tokens (`warnings` in
  `--json`), and `tine cost` shows a lower bound. `--fleet` keeps every subagent of up to
  3,000 events, each in a run with only its own steps, and says what it left out. With
  hundreds of subagents it takes minutes.
- **The same large session imported both ways** counts once in `tine stats`, which knows
  a Claude Code response by its session and message. `unique_steps` goes by step id, and
  the subagents of a large `--fleet` have other ids than in a plain import: for a sum
  with `tine query`, keep one of the two.
- **A growing large session** can still be followed on one ref. When its own events leave
  less room, a subagent that was kept may no longer fit; the import then says that the
  ref is not continued, and `--force` replaces it.
- **`--fleet`** stores the session's root run this way and each subagent under
  `heads/fleet/<root>/<agent>`, a new set each time. **Entire** checkpoints
  (`--all`) and **Inspect** logs keep the refs they always had, one per session or
  sample, and importing one again moves only that ref.
- **`tine mcp-proxy --repo`** stores its session under `runs/<id>` too.
- **Recorders** are different: `tine record --repo R --ref REF`, `mcp-proxy --ref`
  and the framework callbacks (`ref="heads/main"`) record your own program's next
  run, so they move the ref they name each time. The reflog keeps the previous run.
- **Continuing an imported run** from Python: `Recorder.resume(repo, "runs/<id>",
  ref="heads/NAME")`. A `runs/` ref never moves, so `ref` is required unless
  `heads/main` holds that run.
- **Hooks** (`tine enable`) keep `heads/capture/<harness>/<session>`.

`tine log --all --oneline` lists imported runs with the rest, `tine repo branch -a`
lists their refs, and `tine repo branch -d runs/<id>` drops one. A `runs/` ref
keeps its run from `gc` and `prune` and is indexed by `tine query` and `tine
repo search`. `tine push --all` sends `heads/*` only; `tine push --runs` sends the
imported runs, so a transcript is not published by a push of your branches.

To advance `heads/main` with every import, as before: `tine import ... --repo .
--ref heads/main --force`.

Provider spellings from the semantic-convention registry are mapped onto the
catalog's ids at import — `gcp.gemini` / `gcp.vertex_ai` / `gcp.gen_ai` →
`google`, `x_ai` → `xai`, `mistral_ai` → `mistral`, `aws.bedrock` → `bedrock`,
`azure.ai.openai` / `azure.ai.inference` → `foundry`, and LangChain's
`google_genai`, `mistralai`, `azure_openai`, … likewise — so those calls price
instead of reading `unknown`. The original attribute stays on the span.

**Agent CLI telemetry.** Claude Code (`CLAUDE_CODE_ENABLE_TELEMETRY=1`, plus
`CLAUDE_CODE_ENHANCED_TELEMETRY_BETA=1` for traces), Codex (`[otel]` in
`config.toml`) and Gemini CLI (`telemetry.enabled`) export OTLP. Their traces
import with `--format otel-json`: Claude Code's spans carry bare
`input_tokens` / `output_tokens` / `cache_read_tokens` /
`cache_creation_tokens` and no `gen_ai.usage.*`, and each
`claude_code.llm_request` becomes a priced model step (`claude_code.interaction`
a human step, `claude_code.tool` a tool step, `tool.blocked_on_user` an
approval). Their richer log events import with `--format otel-logs`: Claude Code
`api_request` / `user_prompt` / `tool_result` / `tool_decision` / `api_error`,
Codex `codex.sse_event` (`response.completed`) / `user_prompt` / `tool_result`
/ `tool_decision`, and Gemini CLI `gemini_cli.api_response` / `user_prompt` /
`tool_call` / `api_error` and `gen_ai.client.inference.operation.details`; each
becomes a priced event, chained per session in time order. The event cap is
enforced while records are read (at most 400,000 raw log records), so an
oversized file is refused before any session chain is built. `otel-json` also
accepts the collector file exporter's one document per line. `--format`
defaults to `auto`, which recognizes each of these by shape.

A message array serialized into one attribute string (`gen_ai.input.messages`)
is decoded only within the 16 MiB line bound and the structural-token budget;
beyond that it stays in the attributes as text and the event carries an import
warning.

`python examples/otel_interop.py` runs this path offline, end to end, and then
exports the imported run back out.

### Framework recipes over OTLP

Four agent frameworks reach OpenTine through the path above with no OpenTine
code in the agent process. Each recipe has an OTLP/JSON fixture under
`tests/fixtures/otel_frameworks/` that is imported into a run, exported again,
and checked to carry every attribute the framework emitted, unchanged.

| Framework | Emits | Instrument with |
| --- | --- | --- |
| Claude Agent SDK | GenAI conventions (`invoke_agent`, `chat`, `execute_tool`) | the SDK's OpenTelemetry export (`CLAUDE_CODE_ENABLE_TELEMETRY=1`, `OTEL_TRACES_EXPORTER=otlp`) |
| OpenAI Agents SDK | OpenInference | `openinference-instrumentation-openai-agents` |
| LangGraph | OpenInference | `openinference-instrumentation-langchain` |
| Pydantic AI | GenAI conventions, 1.36 messages | `Agent(..., instrument=True)` |

Point the exporter at `tine serve --otlp` (see `tine serve --help`) or at any
collector writing OTLP/JSON to a file, then import:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 python agent.py
tine import traces.json --format otel-json --repo .
```

OpenInference attributes are mapped onto their GenAI equivalents **beside**
the original key, never instead of it, and a key the span already carries in
GenAI form wins:

| OpenInference | GenAI |
| --- | --- |
| `openinference.span.kind` `LLM` / `EMBEDDING` / `TOOL` / `AGENT` / `RETRIEVER` | `gen_ai.operation.name` `chat` / `embeddings` / `execute_tool` / `invoke_agent` / `retrieval` |
| `llm.model_name` | `gen_ai.request.model` |
| `llm.system`, `llm.provider` | `gen_ai.system`, `gen_ai.provider.name` |
| `llm.token_count.prompt` / `.completion` / `.total` | `gen_ai.usage.input_tokens` / `output_tokens` / `total_tokens` |
| `llm.token_count.prompt_details.cache_read` / `.cache_write` | `gen_ai.usage.cache_read.input_tokens` / `cache_write.input_tokens` (inclusive, split back out) |
| `llm.token_count.completion_details.reasoning` | `gen_ai.usage.reasoning.output_tokens` |
| `tool.name`, `tool.description`, `tool_call.id` | `gen_ai.tool.name`, `gen_ai.tool.description`, `gen_ai.tool.call.id` |
| `agent.name`, `session.id` | `gen_ai.agent.name`, `gen_ai.conversation.id` |
| `input.value` / `output.value` | the step's content, when no message shape carried any |

Attributes no reader claims (framework metadata, request parameters, custom
keys) are stored on the event and written back on export. Captured prompts go
through the same redaction as every other import before they are stored.

### Importing agent session logs

`tine import` also reads the session logs agent CLIs keep for themselves —
Claude Code (`~/.claude/projects/*/*.jsonl`), Codex
(`~/.codex/sessions/**/rollout-*.jsonl`), Gemini CLI
(`~/.gemini/tmp/*/chats/session-*.jsonl`, and the legacy `.json`) and Qwen Code
(`~/.qwen/projects/*/chats/*.jsonl`) and Pi
(`~/.pi/agent/sessions/*/*.jsonl`, `PI_CODING_AGENT_DIR`) — with `--format
claude-code-transcript`, `codex-session`, `gemini-session`, `qwen-session` or
`pi-session` (or `auto`):

```bash
tine import --from-default-location                         # the newest sessions on this machine
tine import latest --from-default-location --price --save run.tine
```

Each API call becomes a model step with its model, provider and exact usage, each
tool call a tool step, each prompt a human step, so `tine pricing reprice` works on a
session that never ran under `tine run`. `CLAUDE_CONFIG_DIR`, `CODEX_HOME`,
`GEMINI_CLI_HOME` and `QWEN_HOME` are honoured; a session-id prefix may stand in
for `latest`. Installed session-end hooks add `--session-from-stdin`: the session is
the one the CLI's hook event names (its `transcript_path` when that file is inside the
CLI's own session folder, else its `session_id`), and the newest log only when the
event names none. A hook or plugin installed by an earlier release imports the newest
log: run the install or the export again to replace it. A run imported from a session log records
`metadata.capture = {"method": "transcript-import", "source_format": …,
"agent_writable": true}`: the agent wrote that log and could have edited it, so
it is only as trustworthy as the machine it ran on. A Claude Code response
that a mid-stream tool result splits across lines is still one model step with
its usage counted once; a session id that is not short and id-shaped (at most
128 of `[A-Za-z0-9._:-]`) is stored as `session-<sha256 prefix>`, as are
per-record ids copied onto several events (`requestId`, `promptId`, `agentId`,
span ids). Tool names repeated on results are clipped to 256 characters, a
Codex call's arguments are recorded with its first output only, a Gemini tool
result attaches to one call even when ids repeat, and Gemini `$patch` merging
is linear. A record with an unexpected field type (`content`, `usage`,
`toolCalls`, `parts`, `logRecords`) is skipped and counted in
`opentine.import_warnings` on the run's first event instead of failing the
import, and an imported local run prices `unknown` (a provider label never makes
a call free: a model call imported without `--price` carries an explicit
`unknown` billing record, and every billing block the source carried is
dropped, whatever its status). The source's own `cost` figure is not the step's
cost either: it is kept as the `opentine.source_reported_cost` attribute, and the
catalog prices the step. The library path, `Recorder.import_events`, applies the
same rule unless called with `trusted_billing=True`.
Claude Code writes each subagent's transcript beside the session, in
`<session>/subagents/agent-*.jsonl`, and a workflow's agents in
`subagents/workflows/<run id>/`; those are imported with the session
(whether the format is detected or named), each
subagent's steps hung under the tool step that spawned it or started its workflow (at most 1,000 files,
real files only, each file on disk read once so hard links are skipped, at most 256 MiB
each and 2 GiB together, and the event cap; any left out are counted in
`opentine.import_warnings`), and `--from-default-location` shows
how many each session has. Each API response is billed once across the whole session, so a
subagent transcript that repeats the response which spawned it is not counted
twice. One message id on two request ids is two responses: some gateways reuse
message ids. Responses a forked session copied from its parent (`forkedFrom`) are
kept as context without usage. Fast-mode and US-only calls (`usage.speed`,
`inference_geo`) keep their `fast` / `fast_us` / `us` tier, in transcripts and
in Claude Code OTel logs alike, and a transcript's `batch` or `priority` call its own. Claude Code telemetry that gives a cache-write total
without its 5-minute and 1-hour split is priced as 5-minute writes, with an import
warning.

In a Codex session every response counts once, compaction included: from its own usage
record when Codex wrote one, else from the rise of the running total. Calls keep the
service tier the session's settings name; calls with no stated tier are priced at the
standard rate, with a warning. A fork opens with its parent's history, which is kept as
context without usage; when the file does not show where the fork's own calls start, they
stay billed and a warning says so. Archived sessions (`~/.codex/archived_sessions`) are
listed too. Codex compresses old sessions (`.jsonl.zst`): those are named, not read.

OpenCode keeps its sessions
in a SQLite database whose schema is still changing and is not imported yet.

## 2. Serialized framework logs

If a framework wrote records rather than spans, name the framework. These
importers are deliberately best-effort: they normalize the common serialized
shapes, and a record they cannot read is skipped rather than guessed at.

```bash
tine import agent.log      --format langchain      --save run.tine
tine import events.json    --format llamaindex     --save run.tine
tine import conversation.jsonl --format autogen    --save run.tine
tine import crew.json      --format crewai         --save run.tine
tine import trace.jsonl    --format openai-agents  --save run.tine
```

Each framework's own id fields are mapped to the span model: LangChain's
`run_id`/`parent_run_id`/`name`, LlamaIndex's `id_`/`parent_id`/`event_type`,
AutoGen's `id`/`parent_id`/`sender`, CrewAI's `id`/`parent_id`/`agent`, and
OpenAI Agents' `span_id`/`parent_id`/`type`.

## 3. Your own event stream

If you already emit structured events, write them as one JSON object per line
and import them as OpenTine `TraceEvent` records:

```bash
tine import events.jsonl --format jsonl --repo .
```

Recognized keys are `kind`, `timestamp` (or `time`/`ts`), `trace_id` (or
`run_id`), `span_id` (or `id`), `parent_span_id` (or `parent_id`),
`causal_span_ids`, `actor`, `model`, `cost`, `duration` (or `latency`), `inputs`
(or `input`), `outputs` (or `output`), `usage`, `billing`, and `attributes`.
`kind` is one of `model`, `tool`, `human`, `policy`, `approval`, `subagent`, or
`error`.

In Python the same thing is a `Recorder`, which is what every path above ends in:

```python
from opentine import Recorder, Repo, TraceEvent

recording = Recorder.start(Repo.open("."), ref="heads/main", prompt="…")
recording.append(TraceEvent(
    kind="model", timestamp=0, trace_id="trace", span_id="model-1",
    model="kimi-k3", inputs={"prompt": "hello"}, outputs={"text": "hi"},
    usage={"input": 12, "output": 3},
))
run_id = recording.finalize()
```

Record a failed step as an `error` event rather than dropping it, so a partial
run stays inspectable. `Recorder.start` captures code, dirty patch, and
environment manifests by default; pass `capture=False` to skip that.
`python examples/v3_repository.py` is a complete worked version.

## 4. Live capture: LangChain and LangGraph

Importing a serialized log is after the fact and only as complete as whatever
the framework chose to write down. The `langchain` extra records the run *as it
happens*, through langchain-core's callback protocol — which LangChain and
LangGraph both dispatch, so one handler covers both:

```bash
pip install "opentine[langchain]"
```

```python
from opentine.integrations.langchain import OpenTineCallbackHandler
from opentine.repository import Repo

handler = OpenTineCallbackHandler(Repo.init("runs"), ref="heads/main")
graph.invoke({"question": "…"}, config={"callbacks": [handler]})
run_id = handler.run_id      # one .invoke() is one finalized v3 run
```

The callback `run_id` becomes the span id, `parent_run_id` the parent edge, the
run's `name` the actor, and `LLMResult` token usage the run's usage — the same
mapping the post-hoc importer applies, through the same `TraceEvent` schema and
the same `Recorder`. Nothing in `opentine.integrations` is imported by
`import opentine`, so the extra is needed only to *use* the handler.

By default a fault in provenance capture is logged and survived rather than
killing the agent run it observes, matching langchain's own default. Pass
`raise_error=True` to make a refusing repository fail loudly.

CrewAI has no live adapter: its event bus identifies work by object reference
rather than by a run/parent id pair, so inferring parentage would produce
plausible but wrong causal edges. CrewAI logs are imported post hoc instead.

## 5. Live capture: agent CLIs

`tine run --harness` wraps an external agent CLI and records its steps:

```bash
tine repo integrate harnesses --installed  # which agent CLIs are here, and what each records
tine run --harness codex --prompt "Inspect this repo" --save run.tine
tine run --harness gemini --prompt "Summarize README.md" --save run.tine
tine run --harness generic --harness-command "agent run" --prompt "Fix tests"
```

`tine repo integrate harnesses` lists every harness name, the command it runs, whether the CLI
is installed, and what a recorded run holds (`--installed`, `--json`). The
catalogued CLIs run in their documented headless JSON modes:

| Harness | Command | Model | Usage | CLI cost | Tools |
|---|---|---|---|---|---|
| `claude-code` | `claude -p --output-format stream-json --verbose` | yes | yes | yes | yes |
| `codex` | `codex exec --json --skip-git-repo-check` | with `--model` / `config.toml` | yes | no | yes |
| `gemini` | `gemini --output-format stream-json -p` | yes | yes | no | yes |
| `qwen-code` | `qwen --output-format stream-json -p` | yes | yes | no | yes |
| `pi` | `pi --mode json` | yes | yes | yes | yes |
| `hermes` | `hermes chat --oneshot --format stream-json -q` | yes | yes | no | yes |
| `openclaw` | `openclaw agent exec --json` | yes | yes | yes | summary |
| `opencode` | `opencode run --format json` | with `--model provider/model` | yes | yes | yes |
| `goose` | `goose run --output-format stream-json -t` | with `--model` / `GOOSE_MODEL` | yes | yes | yes |
| `copilot` | `copilot --output-format json -p` | yes | yes | multiplier only | yes |
| `cline` | `cline --json` | yes | yes | yes | no |
| `amp` | `amp --stream-json -x` | no | yes | no | yes |
| `cursor` | `agent --print --output-format stream-json` | display name | no | no | yes |
| `kimi-code` | `kimi --print --output-format stream-json -p` | with `--model` | no | no | yes |
| `openhands` | `openhands --headless --json -t` | no | no | no | yes |
| `vibe` | `vibe --output streaming --prompt` | with `--model` | if reported | no | yes |
| `grok`, `qoder` | `grok --no-auto-update --output-format streaming-json -p`, `qodercli --output-format stream-json -p` | JSON mode documented, schema not: read as Claude-compatible events (`unverified`) | | | |
| `droid`, `auggie`, `continue` | `droid exec --output-format json`, `auggie --print --output-format json`, `cn --format json -p` | final result only | | | |
| `aider`, `crush`, `kiro` | `aider --yes-always --no-pretty --message`, `crush run -q`, `kiro-cli chat --no-interactive` | text only | | | |

Use `generic` with `--harness-command` (and repeatable `--harness-arg`) for
anything else. `--harness-arg` values are inserted before a harness's prompt flag
(`-p`, `-q`, `--message`), so `--harness-arg --model --harness-arg
gemini-3.8-flash` reaches the CLI as an option. Not catalogued, because no
headless invocation could be confirmed from their docs: Kilo Code, iFlow CLI,
Z.ai ZCode.

Token conventions differ by CLI, and each harness converts to OpenTine's
exclusive buckets before recording: Gemini CLI and Qwen Code count cached tokens
inside `input_tokens` and keep thinking outside `output_tokens` (recorded as
`reasoning`); Goose and Copilot count cache inside input; Pi keeps reasoning
inside output; Codex up to 0.177 reports the thread's running total and from 0.178.0 each
turn's own usage, and the first turn of a resumed thread includes what came before. The
version and the earlier total are read from Codex's session file under `CODEX_HOME`. When
they are not there, the turn that depends on them carries `unconfirmed_usage` and
re-prices as `partial`. Copilot's per-call `cost` is a premium-request multiplier,
recorded as `premium_multiplier` and never booked. A CLI's own dollar figure
(Pi, OpenCode, Cline per call; OpenClaw, Goose per run) is booked on that step;
`tine pricing reprice` re-prices the model steps from the catalog independently.

On Windows, point `--harness-command` at an agent CLI's real executable, not
its npm `.cmd` shim: a batch file is refused any task holding
`" % ! ^ & | < >` or a line break, because `cmd.exe` would re-parse it.

`claude-code` runs `claude -p --output-format stream-json --verbose`, so a
captured run records what Claude Code actually did: one `model` step per API
call with the model, provider, and exact input-side token usage, one `tool`
step per tool call carrying its result, the true per-model output totals from
the final `result` event, and Claude Code's own reported cost on the closing
step. That makes the run priceable afterwards — `tine pricing reprice <run>` re-prices it
from the signed catalog, independently of Claude Code's figure. Fast mode and
US-only inference are recorded as the `fast` / `fast_us` / `us` service tier.
Claude Code's own `total_cost_usd` is booked only when every model's
`costBasis` is `list`; otherwise it is kept as `reported_estimate_usd`. With a
non-Anthropic `ANTHROPIC_BASE_URL` the provider is `local-anthropic-compatible`
(loopback, unmetered) or `anthropic-compatible` (priced unknown), never
`anthropic`; Bedrock, Vertex and Foundry flags still win. Each run carries a
W3C `TRACEPARENT`, so Claude Code's own OTel trace shares the run's trace id,
recorded as `run.metadata.otel_trace_id`.

`codex` runs `codex exec --json --skip-git-repo-check`: one model step per turn
with exact usage (the model from `-m` / `--model` / `-c model=…` or
`~/.codex/config.toml`, profiles included; a `model rerouted` notice updates
it), and tool steps for commands, patches, MCP calls (`server.tool`), web
searches and collab calls. `--oss` / `--local-provider` record the local
provider.

**Whose words stdout is.** A text-mode agent CLI prints the model's answer, so
from 0.9.1 its stdout is recorded as text: a JSON-shaped line is parsed as an
event only when the command asks the CLI for JSON output — the last
`--output-format` / `--format` / `-o` / `--output` / `--mode` value on the
command line decides, or `--json`, and every catalogued harness asks for it by
default — and a currency amount in free text ("cost: $2.50") is booked only for
an operator-written `generic` command. Before, an answer containing a JSON line
or a dollar figure was recorded as a real tool step, error, or charge. stderr is
read on its own pipe and always recorded as text (`"stream": "stderr"`), never
as events or cost. Harness text output is masked across lines from a
private-key `BEGIN` marker to its `END` before it is parsed or stored (bodies
printed with line numbers, quoted, bulleted or indented included), and a failing
run's output tail is redacted before it is cut. A line that is a JSON document —
a JSON-mode CLI's own event — is never truncated as text, so a marker in a
model's answer cannot erase the event's usage, cost or tool calls; private-key
blocks inside its string values are masked and the event re-serialized before
it is buffered or parsed, and an event nested past 512 levels is recorded as
masked text. Each harness
names its own output-format options: Codex's `-o` is its last-message file, so
only `--json` switches the codex harness to JSON.

Process harnesses default to a one-hour wall timeout, a 4-million-character
total output ceiling, and 10,000 parsed events; override them with
`--harness-timeout`, `--harness-max-output`, `--harness-max-events`, and
`--harness-max-line-bytes`. Harnesses do not inherit the parent environment by
default: `--harness-login-env` forwards a fixed set — `PATH`, `HOME`, the
platform config/data/cache directories, and the harness's own login variables —
and `--harness-env NAME` (repeatable) adds named variables to *that* forwarded
set, so it only has an effect alongside `--harness-login-env`. Long runs can
checkpoint with `--autosave PATH` plus `--autosave-interval N` or
`--autosave-seconds T`. Without either, a harness run checkpoints at most every 2 seconds
and only after the run has grown by a quarter, so checkpoint work stays linear
in the output. Event subtrees nested deeper than 256 levels are recorded as
their compact JSON text with a `truncated_depth` marker, so a run can always
be saved.

Because a harness re-executes real work, it is also how nondeterminism gets
caught: `tine replay <run> --verify --harness <name>` runs it twice and compares
the two artifacts.

### Per-turn capture: `tine hook capture` (`opentine-hook/1`)

Instead of wrapping the agent, `tine enable` lets the agent CLI you already run
report every turn. The generic protocol takes one JSON object on stdin and
prints one JSON object on stdout:

```bash
echo '{"protocol": "opentine-hook/1", "event": "tool", "session": "s1",
       "tool": {"name": "Bash", "input": {"command": "ls"}, "output": {"stdout": "a"}}}' \
  | tine hook capture --repo .
# {"event": "tool", "ok": true, "protocol": "opentine-hook/1", "ref": "heads/capture/generic/...", "run": "...", "steps": 1}
```

The protocol is published as a versioned spec, [`docs/spec/hook-1.md`](spec/hook-1.md)
(SPEC 8.16), with conformance vectors in `docs/conformance/vectors/67-hook.json`.

`event` is `prompt`, `tool`, `turn_end` or `session_end`; `prompt`, `tool`
(`name`, `input`, `output`), `message` and `cwd` are optional. Vendor payloads
are accepted unchanged (`hook_event_name` plus `session_id`): Claude Code and
Codex `UserPromptSubmit`/`PostToolUse`/`Stop`/`SessionEnd`, Gemini CLI
`BeforeAgent`/`AfterTool`/`AfterAgent`/`SessionEnd`, GitHub Copilot CLI and
Factory Droid `UserPromptSubmit`/`PostToolUse`/`Stop`/`SessionEnd` (Copilot's
`tool_result` is read as the tool output). Google Antigravity's payload does not
name its event, so its shim passes `--event PreInvocation|PostToolUse|Stop`
and the session is its `conversationId`. With `--agent NAME` the
command prints only inert control JSON (`{"suppressOutput": true}` for Claude
Code, `{}` otherwise) so the CLI never acts on it.

- **One session, one run** on `heads/capture/<agent>/<digest of session id>`,
  `running` until `session_end` marks it `completed`.
- **Durable per step.** Each event's step is written and the ref (fsynced)
  advanced before the command returns, so a session killed with SIGKILL keeps
  every step that finished before the signal. Concurrent hooks of one session
  append in turn under a per-session lock.
- **Off by default.** Nothing is recorded unless the repository's *trusted*
  porcelain config sets `hooks.capture` (trust is pinned to the digest of that
  file and of `.tine/hooks/`, so a cloned `.tine` cannot turn it on). A hook
  never fails the agent: errors are reported in the JSON and it exits 0.
- **Turn callbacks.** At each `turn_end`, callbacks registered in
  `opentine._hook_turns` run first and may return attributes stored on the
  turn's step (the point per-turn workspace snapshots attach to).

`tine enable [--agent NAME] [--dry-run] --repo PATH` points Claude Code, Codex,
Gemini CLI, Copilot CLI (its own `~/.copilot/hooks/opentine.json`), Factory
Droid (`~/.factory/hooks.json`) and Antigravity (the `opentine-capture` hook in
`~/.gemini/config/hooks.json`) at this command (a thin shim per event) and sets
`hooks.capture`; `--dry-run` prints the exact edit as a unified diff and writes
nothing. The original bytes of each config file are kept under
`$XDG_CONFIG_HOME/opentine/enabled/`, and `tine disable` restores them **byte
for byte**. If you edited the file after `enable`, `disable` removes only the
shims and keeps your edits. `tine hook install` (session-end import) is
unchanged and independent.

**Workspace snapshots.** When the trusted config also sets `hooks.snapshot` to
`true`, every `turn_end` stores the agent's working directory as a tree (§1.5.7
of SPEC.md) and links it from the turn's step as `outputs.tree`.
`tine rewind RUN@STEP --tree --repo PATH` then restores the workspace as it was
after that turn (a dry run unless `--apply`). Snapshots read every file under
the working directory, so they stay off unless asked for; a failed snapshot is
recorded under `opentine.hook.callback_errors` and never loses the step.

## 6. Live capture: a single model call

For one call with no framework at all:

```bash
tine run --model anthropic --prompt "Explain the current branch"
tine run --model openai:gpt-6.1-sol --prompt "…" --save run.tine
```

Any OpenAI-compatible server you already run locally is one `tine run --model`
away — no key, no Python, no rate card:

```bash
tine run --model vllm:served-model --prompt "…"   # http://localhost:8000/v1
tine run --model lmstudio --prompt "…"            # http://localhost:1234/v1
tine run --model ollama:llama3.1:8b --prompt "…"  # native adapter
```

Each local preset resolves to the localhost URL its server conventionally
listens on; `--base-url URL` (or `<PRESET>_BASE_URL`) points it at another port
or machine, and `--api-key-env NAME` (or `<PRESET>_API_KEY`) supplies a key for a
server that wants one. A hosted preset's own key never follows `--base-url` to
another host: `--base-url` on a hosted preset (Groq, DeepSeek, …) needs
`--api-key-env`. Local API usage is recorded `unmetered` — at capture and
when `tine pricing reprice` re-prices the run — so these runs are captured, verified, and
diffed like any other; they just carry no dollar figure. Reasoning a server
leaves inline (`<think>…</think>`, `[THINK]…[/THINK]`, raw Harmony channels) is
split into reasoning for whole messages and streams alike. Ollama Cloud models
(`:cloud` tags, or `https://ollama.com`) are recorded as `ollama-cloud`, never
`unmetered`, and Ollama's cached prompt count is recorded as cache reads.

Anthropic-compatible and Responses-compatible servers are reachable from Python:
`Anthropic(base_url=…, provider=…, unmetered=…, cache_inclusive=…)` targets the
`/v1/messages` that Ollama, LM Studio, llama.cpp, vLLM and gateways serve, and
`OpenAI(base_url=…, provider=…, responses=True)` a compatible `/v1/responses`.
An explicit non-Anthropic `base_url` never receives `ANTHROPIC_API_KEY` /
`ANTHROPIC_AUTH_TOKEN`: pass `api_key=` or set `ANTHROPIC_COMPAT_API_KEY` (a
placeholder is sent otherwise). From the CLI, `tine run --model anthropic:MODEL
--base-url URL` records the run as `local-anthropic-compatible` (loopback,
unmetered) or `anthropic-compatible`. `ANTHROPIC_BASE_URL` set in the
environment keeps the SDK's own behaviour, as the operator's pairing of
endpoint and key.

See [GETTING_STARTED.md](GETTING_STARTED.md#2-your-first-captured-run-with-no-code)
for the provider list and the exclusivity rules.

## 6b. Live capture: an MCP session (0.38)

`tine mcp-proxy` stands between an MCP client and an MCP server and records
every JSON-RPC exchange (`initialize`, `tools/call`, `resources/read`,
`prompts/get`, notifications, server-to-client requests) as a `tool` step:

```bash
# stdio: point the client at this command instead of the server's own
tine mcp-proxy --save mcp.tine -- python my_server.py --flag
# Streamable HTTP: point the client at http://127.0.0.1:8808/
tine mcp-proxy --http-upstream https://mcp.example.com/mcp --listen 127.0.0.1:8808
```

- **Transparent.** The relayed bytes are never changed or reordered: each chunk
  is forwarded before the recorder sees it, and the recorder sits behind a
  bounded queue (a full queue drops the *record*, never the message, and the
  count is stored as `metadata.mcp_proxy.dropped`). The server's stderr passes
  through; the proxy's own messages go to stderr because stdout is the protocol
  channel. Over HTTP, POST, GET (SSE) and DELETE are relayed with their headers,
  `Mcp-Session-Id` included.
- **Redact before hashing.** Each request is paired with its response by
  JSON-RPC id, and both are redacted before the step is built, so step ids hash
  redacted payloads only and no secret reaches the saved run.
- **Bounded.** At most 16 MiB of one message is recorded (a larger one is
  stored as an `opentine_oversize` marker); an HTTP request body over 64 MiB is
  refused with 413; unanswered requests are capped at 4,096.
- **Nothing left out in silence.** A request body in a charset other than UTF-8 is refused
  with 415. An answer whose body the proxy cannot read as MCP messages leaves a step with
  `unrecorded: true` that says why: any content type but JSON and an event stream, another
  charset, a content encoding, a redirect to another server. Then, and after an oversized,
  unparsed or dropped message, the run's `mcp_proxy` metadata says `complete: false`. Text in
  a 202 answer, an empty body, and an event with a name of its own (`ping`) are not missed,
  because clients skip them, unless they may hold a JSON-RPC message.
- **Incremental.** The run is re-saved (atomically) at most every 0.2 s while it
  grows, so a killed proxy leaves a partial run. Without `--save` it is written
  to `.tine_runs/mcp-proxy-<UTC time>-<pid>.tine`. `--repo PATH [--ref REF]`
  also installs the finished run into a repository, under `runs/<id>` or REF.
- **Loopback by default.** `--listen` must be a loopback address unless
  `--allow-non-loopback`; on a loopback bind the `Host` header must name the
  loopback address and an `Origin`, when sent, must be a loopback origin (the
  DNS-rebinding guard of the OTLP receiver).

A recording failure is logged to stderr and the session carries on. The exit
code is the stdio server's own.

## 6c. Live capture: TypeScript agents (0.47)

[`ts/capture`](../ts/capture) (`@opentine/capture`, no runtime dependencies)
turns a Vercel AI SDK `generateText`/`streamText` result or an OpenAI Agents
SDK `RunResult` into `opentine-hook/1` events (prompt, one `tool` step per
call with its paired result, `turn_end` with the final text) and delivers them
with `tine hook capture --agent=generic`, one process per event, no shell.
Capture must be enabled in the repository (`tine enable`).

## 7. Getting it back out

Capture is not a one-way door. `tine export` renders any run as GenAI spans in
the same shape `--format otel-json` reads, so import and export are inverses:

```bash
tine export run.tine --output spans.json
tine export run.tine --format atif --output trajectory.json
tine export run.tine --endpoint http://127.0.0.1:4318 --service-name my-agent
tine key generate --agent me                                               # once: the signing key
tine export run.tine --format intoto --agent me --output run.intoto.jsonl  # signed provenance
```

Spans carry `gen_ai.operation.name`, request/response model, nanosecond
start/end times, trace/span/parent ids, links for causal edges, and a span kind
per step (a model call is `CLIENT`, in-process work is `INTERNAL`). Content goes
out **twice** so one document renders everywhere: `gen_ai.prompt` /
`gen_ai.completion` for readers that know the v1.27.0 conventions, and the
structured `gen_ai.input.messages` / `gen_ai.output.messages` arrays that
current backends such as Arize Phoenix and Langfuse render, with the scope's
`schemaUrl` naming the v1.36.0 conventions. Cost has no GenAI convention, so it
travels under the one documented `opentine.cost_usd` attribute (billing under
`opentine.billing`), and the importer reads both back: a run exported priced
imports priced, with the amount carried as the exact decimal string. Usage goes
out as the current conventions spell it: `input_tokens` / `output_tokens` totals
that *include* the `cache_read.input_tokens`, `cache_creation.input_tokens` and
`reasoning.output_tokens` sub-counts beside them, so any backend sees every token
a step consumed. What no convention spells (the 1-hour cache-write TTL, an extra
dimension) rides exactly in `opentine.usage`. Every key is spelled once, in
`opentine.trace._genai_semconv`, so import and export cannot drift.

Practical notes for a real backend:

- The push sends `Content-Type: application/json` and `Accept-Encoding:
  identity`, and nothing else — there is no flag for authorization headers. For
  a backend that needs credentials (Langfuse Cloud, a hosted vendor endpoint),
  point `--endpoint` at a local OpenTelemetry Collector and let the collector's
  exporter attach them. The whole push has a 120 s deadline.
- A cleartext push is refused unless the endpoint host is a **literal loopback
  IP** — `127.0.0.1` or `[::1]`, not the name `localhost` — or
  `--allow-insecure` is passed. A run carries prompts and completions.
- `/v1/traces` is appended to the endpoint's path unless it already ends there
  (a query string stays a query string), so a base endpoint like
  `http://127.0.0.1:4318` is enough.
- Span ids have the OTLP shape: a native run's `traceId` (32 hex) and `spanId`
  (16 hex) are derived from the run and step ids, which ride along as
  `opentine.run_id`, `opentine.step_id`, `opentine.parent_step_id` and
  `opentine.causal_step_ids`; ids that already have the OTLP shape are kept.
  The importer restores the originals, so export → import keeps every id.
- The document is scrubbed of credential-shaped text before it is written or
  pushed, so an artifact written before 0.9.1 does not ship the tokens its
  writer kept.
- Export is read-only over provenance: the artifact is never rewritten.

In Python the same conversion is two functions:

```python
from opentine import Repo, to_otel_genai, to_otel_genai_document

repo = Repo.open(".")
spans = to_otel_genai(repo.load_run("heads/main"))
document = to_otel_genai_document(repo.load_run("heads/main"), service_name="agent")
```

Both accept a `TraceEvent`, an iterable of them, or anything with `.steps` — a
v2 `Run`, a loaded `.tine` file, or a v3 repository run.

## Which agents did what

Every recorded tool call is also an *action*: its verb (`exec`, `file.read`,
`file.write`, `file.delete`, `net`, `mcp`, `git`, `spawn_subagent`), the
programs it ran (through `sudo`, `env`, `bash -c` and `&&`/`;`/`|` chains), the
paths and hosts it named, the MCP server and tool, and the agent, session,
model and provider that made it — all from redacted content. Shell-side
writes count as `file.write` with their paths: redirects (`>`, `>>`, `&>`),
`tee`, `cp`/`mv`/`install`/`ln` destinations, `sed -i`, `dd of=`, `truncate`,
`touch` and `chmod`/`chown`/`chgrp` targets; the whole command is marked, so
`touched` can over-report a read in the same command line but never misses a
listed writer. A URL's host is kept even when redaction rewrote its
userinfo. `tine agent who`,
`tine agent actions`, `tine agent touched` and `tine agent audit --policy` query them through a
rebuildable SQLite index; MCP clients use `find_actions`. The name and arguments
are read wherever a capture keeps them (a transcript's `tool_calls`, a JSON
string, a captured event's actor), so runs recorded by earlier releases are
covered too. A tool call with no readable name or arguments, or that a model
made and no result was recorded for, is counted in `coverage.unreadable_calls`.
`tine agent audit` then fails as partial, names the first such runs, and passes
with `--allow-partial`. Gemini output
modalities (image, audio, video) and OpenAI audio/image token details are
recorded as separate usage dimensions, and OTel
`gen_ai.usage.<modality>.<side>_tokens` map to the same dimensions.

## What capture does *not* do

Redaction is typed and path-aware and runs before canonicalization and hashing,
but no automatic redactor can prove arbitrary prose is secret-free. Review
free-form model and tool output before sharing a run. The v2→v3 migrator keeps
the original artifact byte-exact as a legacy blob, so it can retain source
secrets and should be reviewed before synchronization. See
[SECURITY_MODEL.md](SECURITY_MODEL.md).

## Next

- [CONCEPTS.md](CONCEPTS.md) — what an event, a digest, and a ref actually are.
- [GETTING_STARTED.md](GETTING_STARTED.md) — the end-to-end walkthrough.
- [REPOSITORY.md](REPOSITORY.md) — v3 objects, packs, remotes, and MCP.
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md#tine-import-reports-no-trace-events-found)
  — when an import finds no events.

`--format atif` writes one ATIF-v1.8 trajectory document (to a file or stdout only; it cannot be pushed with `--endpoint`). `tine import` reads ATIF v1.0-v1.8 and OpenCode's `opencode.db` (read-only; `opencode.db::<session id>` picks a session).
