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

OpenTine has two deliberately separate compatibility surfaces:

- Portable `*.tine` files are written in **format v4** by default since 0.26
  (SPEC Part 9): one RFC 8785 file bundling the run's v3 objects, signed with
  `tine-sig/3`. `tine migrate --to v4 FILE` (the default `--to`) upgrades an
  older file beside the original. Every older file (v1, v2) stays readable and
  verifiable forever, and no read rewrites it. Files and repositories written
  by 0.26 need opentine 0.26 or newer. Since 0.42 `.tine` files are written as
  v5 (text blobs as text; same oids, root and signatures), which needs opentine
  0.40 or newer; `tine --writer-format 4 ...` writes v4 for 0.26-0.39, and the
  deprecated v2 is `tine --writer-format 2 ...` or `OPENTINE_FORMAT=2`. Existing
  `Run`, `Agent`, signing, replay, and `total_cost` APIs continue to work.
- A `.tine/` repository stores verified v3 `blob`, `event`, `run`,
  `attestation`, and `annotation` objects, refs, reflogs, packs, and indexes.

The v3 repository compares agent behavior semantically; it does not line-merge
transcripts.

## How it works

Every run becomes a content-addressed graph — model steps, tool calls, and
outcomes, each named by digest. Fork from any step to retry a different way;
`tine replay --verify` re-derives the run and proves it reproduces (digests
intact, no structural drift) — all without losing provenance.

<p align="center">
  <img src="https://raw.githubusercontent.com/0xcircuitbreaker/opentine/main/docs/assets/readme-run-tree.svg" alt="OpenTine run tree: fork, retry, and verify without losing provenance" width="820" />
</p>

## Research loops

A loop that changes itself and keeps the better variant can record each step
here and have the keep decision checked later by someone who does not trust the
loop. The pages that cover it:

- [SELF-IMPROVING-LOOPS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/SELF-IMPROVING-LOOPS.md): how promotion, lineage and integrity fit together.
- [REFERENCE-LOOP.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/REFERENCE-LOOP.md): a runnable loop in `examples/reference_loop`, using the public API only.
- [EVALS-PROMOTION.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/EVALS-PROMOTION.md) and [EVAL-PLANS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/EVAL-PLANS.md): signed evals and the promotion test.
- [LINEAGE.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/LINEAGE.md), [INTEGRITY.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/INTEGRITY.md) and [HOLDOUTS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/HOLDOUTS.md): variant history, protected surfaces and sealed holdouts.

The full list is in [docs/README.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/README.md).

## Install

OpenTine 0.9.x supports Python 3.11 through 3.14.

```bash
pip install opentine
```

Provider SDKs are optional:

```bash
pip install "opentine[anthropic]"
pip install "opentine[openai]"  # also hosted and local OpenAI-compatible APIs
pip install "opentine[google]"
pip install "opentine[mcp]"     # MCP server; works with MCP SDK 1.x and 2.x
pip install "opentine[langchain]" # live callback capture for LangChain/LangGraph
pip install "opentine[all,mcp]" # every provider SDK plus MCP
```

`all` installs the Anthropic, OpenAI, and Google SDKs (and, before Python 3.14,
the zstd backport); it does not include `mcp` or `langchain`. The Anthropic adapter works with both the 0.x SDK and the
1.x SDK (which no longer accepts `temperature` as a keyword; OpenTine sends it in
the request body for the models that take it). Ollama needs no extra because it uses the core `httpx`
dependency.
The deprecated `crypto` and `compat` extras are retained for older installation
instructions (see [docs/DEPRECATION.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/DEPRECATION.md)); `compat` is the same
as `openai`, and `crypto` installs nothing new: `cryptography` is already a required core dependency, so Ed25519 signing,
signed pricing catalogs, and the encrypted reference remote work from a plain
`pip install opentine`.

Provider credentials come from the environment. `.env.example` shows the
provider API keys plus the search-tool, pricing, and self-hosted-remote settings
OpenTine reads; adapters additionally honour provider-specific `*_BASE_URL`
overrides and `GLM_REGION`.

## Quickstart

This example calls Anthropic, so it needs the `anthropic` extra and a key:

```bash
pip install "opentine[anthropic]"
export ANTHROPIC_API_KEY=sk-ant-...
```

Without the extra the first model call raises
`ImportError: pip install opentine[anthropic]`; without the key the provider
rejects the request. Swap in `opentine.models.openai`, `opentine.models.google`,
or `opentine.models.ollama` and the matching variable from `.env.example` to run
against something else.

The shortest first run needs no Python at all — `tine run --model` drives a
bundled adapter straight from the command line and saves the run it produces:

```bash
tine run --model anthropic --prompt "Explain the current branch"
tine run --model openai:gpt-6.1-sol --prompt "Explain the current branch" --save result.tine
```

`--model` takes `provider` or `provider:model`; without a model id the adapter
keeps its own default. Valid providers are `anthropic`, `openai`, `google`, and
`ollama`; every hosted OpenAI-compatible adapter — `bedrock`, `cerebras`,
`cohere`, `deepinfra`, `deepseek`, `fireworks`, `glm`/`zai`, `grok`, `groq`,
`hermes`, `huggingface`, `inception`, `kimi`, `meta`, `minimax`, `ministral`,
`mistral`, `nvidia`, `openrouter`, `qwen`, `sambanova`, `stepfun`, `tinker`,
`together`, `upstage`, `vercel`, and `xiaomi`; and every local OpenAI-compatible runtime —
`aphrodite`, `docker-model-runner`, `dynamo`, `foundry-local`, `jan`,
`koboldcpp`, `lemonade`, `litellm`, `llama-cpp-python`, `llamacpp`,
`llamafile`, `lmdeploy`, `lmstudio`, `localai`, `mistralrs`, `mlx-lm`,
`nvidia-nim`, `ovms`, `sglang`, `tabbyapi`, `tensorrt-llm`, `tgi`, `unsloth`,
`vllm`, and `xinference`, each of which resolves to the localhost URL its server
conventionally listens on (`foundry-local` and `ovms` have none and need
`--base-url`). `--base-url URL` and `--api-key-env NAME` point any of them at
another port, machine, or key-protected server:

```bash
tine run --model vllm:served-model --prompt "Explain the current branch"
tine run --model lmstudio --prompt "Explain the current branch"
tine run --model llamacpp --base-url http://127.0.0.1:9931/v1 --prompt "Explain the current branch"
```

A local runtime has no rate card, so its runs record usage with the API cost
`unmetered` — the same treatment `ollama` gets; naming one buys capture, not a
price. (`litellm` is the exception: it proxies possibly-paid backends, so it
reports `unknown` cost rather than `unmetered`.) A name outside the list is
reported with the full list. The mode is exclusive with a script argument and
with `--harness`.

For anything with tools, a budget, or more than one prompt, build the agent
yourself:

```python
from opentine import Agent
from opentine.models.anthropic import Anthropic

agent = Agent(model=Anthropic("claude-sonnet-5-5"))
run = agent.run_sync("Explain the current branch")
run.save("result.tine")
```

```bash
tine show result.tine
tine verify result.tine
tine show result.tine --cost
tine fork result.tine --from-step 0 --save retry.tine
tine replay result.tine --mode cache --save replayed.tine
tine diff result.tine retry.tine
```

`Run.load()` reads v1, v2, v4 and v5, migrates v1 in memory, and `Run.save()` writes
v5 (`OPENTINE_FORMAT=4` for v4, `OPENTINE_FORMAT=2` for the deprecated v2). HMAC-SHA256
and Ed25519 signatures are implemented through `tine trust sign`, `tine key generate`, and
fail-closed `tine verify` options. See [TINE_FORMAT.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/TINE_FORMAT.md).

## The model-agnostic core

OpenTine records `(provider, model, usage)` on every step as **opaque data**. It
does not have to recognize the provider, the model id, or the shape of the usage
dictionary to store them, and nothing in the kernel — verify, fork, diff, replay
— reads them. Dollars are applied afterwards, by a separate signed catalog:

```bash
tine show run.tine --cost             # the cost recorded at capture time
tine show run.tine --price            # re-derive it now from (provider, model, usage)
tine show run.tine --price --at 2026-07-15  # …against the catalog effective that day
tine import trace.json --format otel-json --price --save run.tine
```

`tine show --cost` (`tine cost`) sums what was recorded when the run happened;
`tine show --price` (`tine pricing reprice`) computes
the cost post-hoc from the record and writes nothing, so an imported or uncosted
run can be priced too, and a step no card covers is reported `unknown` rather
than as free. A provider OpenTine has never heard of still produces a complete,
verifiable, diffable, forkable run — and becomes priceable the day someone
writes a card for it, with no new release and no adapter.

So `opentine.models` is a **capture convenience**, not the boundary of what
OpenTine supports: it is there so a first run costs one command, not because a
run has to come from it. The universal, model-agnostic on-ramp is
OpenTelemetry GenAI — `tine import --format otel-json` needs no adapter, no key,
and no rate card, and prices the result afterwards if you ask it to. See
[CAPTURE.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CAPTURE.md).

## Universal usage and billing

Every built-in model adapter returns the compatible `text`, `tool_calls`, and
numeric `cost` fields plus normalized `usage` and explicit `billing` metadata.
`cost` is always the known subtotal; it is never silently borrowed from another
provider or model.

Billing status distinguishes:

- `complete`: all observed dimensions have pinned rates;
- `partial`: a known subtotal exists but at least one dimension is unpriced;
- `unknown`: no exact price can be determined;
- `unmetered`: local API usage has no API charge, though infrastructure can
  still cost money.

Calculations use `Decimal`, exclusive input/output/cache/reasoning buckets,
effective dates, context thresholds, and service-tier modifiers. Provider APIs
normally report token consumption—not the final invoice—so the result is an
estimate tied to the pinned catalog and local overlays.

Inference never performs a live price lookup. Inspect or update pricing only
through explicit commands:

```bash
tine pricing list --provider kimi
tine pricing show xai grok-4.5
tine pricing show mistral ministral-14b-2512 --json
tine pricing check
tine pricing update ./new-signed-catalog.json
```

The signed bundled snapshot covers OpenAI, Anthropic, Kimi, DeepSeek, Gemini,
Grok/xAI, GLM/Z.AI, Qwen, Groq, Together, Mistral/Ministral, and OpenRouter
Hermes models. Direct Nous/Hermes pricing is marked dynamic and requires a local
overlay rather than pretending it is free. Unknown hosted models remain
runnable and visibly unpriced. `Budget(strict_cost=True)` stops before the next
call after billing becomes indeterminate.

Current exact cards include Claude Opus 5.5, Sonnet 5.5, Haiku 5.5, Fable 5.1
and Mythos 5.1, GPT-6.1 Sol, GPT-6 Astra/Sol/Luna and the GPT-5.6 family, Kimi K3
(with cache writes), GLM-5.3 and 5.3-Flash/FlashX, Gemini 3.8/3.7/3.6 Flash,
Grok 4.7, Qwen 3.8 Max/2.4T-A95B/27B/Flash/Omni-Flash, DeepSeek V4.1-Flash and
V4 Pro (priced peak/off-peak, with Chinese public holidays off-peak), and
current Mistral/Ministral families. Catalog coverage is intentionally curated rather
than an allowlist: any model identifier remains runnable, and models without an
exact effective card are reported as `unknown` instead of receiving a guessed
price.

See [PRICING.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/PRICING.md) for resolution order, provenance, and the catalog
maintenance boundary.

## Model adapters

Native adapters:

```python
from opentine.models.anthropic import Anthropic
from opentine.models.google import Google
from opentine.models.ollama import Ollama
from opentine.models.openai import OpenAI

OpenAI("gpt-6.1-sol")  # native Responses API
Anthropic("claude-sonnet-5-5")
Google("gemini-3.8-flash")
Ollama("qwen3")  # usage/timing retained; API is unmetered
```

Hosted OpenAI-compatible adapters use Chat Completions with provider-scoped
usage and prices:

```python
from opentine.models.compat import (
    DeepSeek,
    GLM,
    Grok,
    Groq,
    Hermes,
    Kimi,
    Ministral,
    Mistral,
    OpenRouter,
    Qwen,
    Together,
)

Kimi()  # kimi-k3, api.moonshot.ai
DeepSeek()  # deepseek-flash (V4.1-Flash)
GLM()  # glm-5.3 / Z.AI global endpoint
Grok()  # grok-4.7
Qwen()  # qwen3.8-max international endpoint
Ministral()  # ministral-14b-2512
OpenRouter()  # openai/gpt-oss-120b
Hermes()  # direct Nous; local price overlay expected
```

`GLM_REGION=china` (or a legacy dotted GLM key) selects the BigModel China
endpoint and provider identity `glm-cn`; add a regional catalog overlay rather
than applying Z.AI global USD rates to that endpoint.

OpenAI native calls use Responses API items, tool-call continuation state,
refusals, and final usage. Anthropic handles cache-write buckets, reported
inference geography, and adaptive sampling restrictions. Kimi omits unsupported temperature fields and preserves
reasoning continuation. Google extracts usage instead of reporting zero, and
Ollama retains token counts plus load/evaluation timing.

### Local and generic compatible runtimes

OpenTine has native Ollama support and one exact-base OpenAI-compatible surface
for the broader local ecosystem. The named presets are conveniences, not
separate protocol forks — and each one is also a `tine run --model` word, so a
server already listening on localhost is one command away with no Python:

```bash
tine run --model sglang:served-model --prompt "…"   # http://localhost:30000/v1
```

The CLI word is the preset's own recorded `provider` string, and the same
adapters are available in Python:

```python
from opentine.models.compat import LMStudio, LocalOpenAICompatible, OpenAICompatible, SGLang

LMStudio("loaded-model")
SGLang("served-model")

# `base_url` is exact; it is never changed or given a second `/v1` suffix.
local = LocalOpenAICompatible(
    "served-model",
    base_url="http://localhost:3000/api",  # for example, Open WebUI
    api_key="local-secret",
    supports_tools=False,
    include_usage=True,
    extra_body={"chat_template_kwargs": {"enable_thinking": True}},
)

# Hosted gateways default to unknown billing, not local/unmetered billing.
gateway = OpenAICompatible(
    "provider/model",
    base_url="https://gateway.example/openai",
    api_key="gateway-secret",
)
```

`LocalOpenAICompatible(host=...)` appends `/v1` once; pass `base_url=...` for
an exact nonstandard prefix. `OpenAICompatible` and custom OpenAI endpoints do
not inherit ambient proxy settings, do not follow redirects, and never forward
`OPENAI_API_KEY` implicitly. Use `OPENAI_COMPAT_API_KEY` or an explicit key.
Configured provider endpoints are trusted infrastructure: SDKs can buffer a
provider response before OpenTine applies retained-content limits.

Common compatible endpoints are:

| Runtime | Typical exact base | OpenTine surface |
|---|---|---|
| LM Studio | `http://localhost:1234/v1` | `LMStudio` |
| vLLM / Unsloth | `http://localhost:8000/v1` | `VLLM` / `Unsloth` |
| llama.cpp | `http://localhost:8080/v1` | `LlamaCpp` |
| LocalAI | `http://localhost:8080/v1` | `LocalAI` |
| Jan | `http://localhost:1337/v1` | `Jan` |
| llama-cpp-python | `http://localhost:8000/v1` | `LlamaCppPython` |
| MLX-LM | `http://localhost:8080/v1` | `MLXLM` |
| NVIDIA NIM / TensorRT-LLM | `http://localhost:8000/v1` | `NvidiaNIM` / `TensorRTLLM` |
| SGLang | `http://localhost:30000/v1` | `SGLang` |
| Hugging Face TGI | `http://localhost:8080/v1` | `TGI` |
| Open WebUI | `http://localhost:3000/api` | exact `base_url` |
| LiteLLM Proxy | `http://localhost:4000/v1` | `LiteLLM`; may route paid APIs |
| llamafile | `http://localhost:8080/v1` | `Llamafile` |
| Docker Model Runner | `http://localhost:12434/engines/v1` | `DockerModelRunner` |
| AMD Lemonade | `http://localhost:13305/api/v1` | `Lemonade` |
| mistral.rs | `http://localhost:1234/v1` | `MistralRs` |
| TabbyAPI / ExLlamaV3 | `http://localhost:5000/v1` | `TabbyAPI` |
| Xinference | `http://localhost:9997/v1` | `Xinference` |
| LMDeploy | `http://localhost:23333/v1` | `LMDeploy` |
| NVIDIA Dynamo | `http://localhost:8000/v1` | `Dynamo` |
| Aphrodite | `http://localhost:2242/v1` | `Aphrodite` |
| Foundry Local | dynamic port; base URL required | `FoundryLocal` |
| OpenVINO Model Server | `/v3`; base URL required | `OVMS` |
| GPT4All | `http://localhost:4891/v1` | `LocalOpenAICompatible` |
| KoboldCpp | `http://localhost:5001/v1` | `KoboldCpp` |
| text-generation-webui | `http://localhost:5000/v1` | `LocalOpenAICompatible` |
| MLC-LLM and llama-swap | configured server base, usually `/v1` | `LocalOpenAICompatible` |

Every row above that names a preset class is also a CLI provider word —
`aphrodite`, `docker-model-runner`, `dynamo`, `foundry-local`, `jan`,
`koboldcpp`, `lemonade`, `litellm`, `llama-cpp-python`, `llamacpp`,
`llamafile`, `lmdeploy`, `lmstudio`, `localai`, `mistralrs`, `mlx-lm`,
`nvidia-nim`, `ovms`, `sglang`, `tabbyapi`, `tensorrt-llm`, `tgi`, `unsloth`,
`vllm`, `xinference` — resolving to exactly the base above. Each preset also
reads `<PRESET>_BASE_URL` and `<PRESET>_API_KEY` (for example
`LLAMACPP_BASE_URL=http://127.0.0.1:9931/v1` for llama.cpp's newer default
port, `JAN_API_KEY`, `TABBYAPI_API_KEY`), and `tine run --model` takes
`--base-url` and `--api-key-env`. A real key from the environment is still held
to the cleartext rule: plain `http://` only to a loopback address. A hosted
preset's own key never follows `--base-url` to another host (`--base-url` on a
hosted preset needs `--api-key-env`), and `--model anthropic --base-url` sends
`ANTHROPIC_COMPAT_API_KEY`, never `ANTHROPIC_API_KEY` /
`ANTHROPIC_AUTH_TOKEN`; the SDKs' environment headers
(`ANTHROPIC_CUSTOM_HEADERS`, `OPENAI_CUSTOM_HEADERS`) are not sent there either.
The rows
answered by `LocalOpenAICompatible` or an exact `base_url` stay Python-only.
Reasoning a server leaves inline (`<think>…</think>`, `[THINK]`, raw Harmony
channels) is split into reasoning rather than recorded as the answer.

Model IDs, tool calling, reasoning fields, multimodal input, and usage reporting
depend on the loaded model, chat template, runtime version, and server flags.
Set `supports_tools=False` where needed and request `include_usage=True` only
when the server implements final stream usage. Local API cost is `unmetered` by
default; supply `rates=` to account for infrastructure. The `LiteLLM` preset
and `OpenAICompatible` deliberately default to unknown billing because a
gateway may route paid hosted APIs.

## V3 repository

```bash
tine init .
tine repo migrate --to-v3 result.tine --repo . --ref heads/main
tine repo storage fsck --repo .
tine repo log heads/main --repo .
tine repo fork heads/main --from-event event:sha256:... --ref experiments/alt --repo .
tine repo resume heads/main --ref experiments/live --repo .
tine trust promote experiments/alt --name released --repo .
tine repo object run:sha256:... --repo . --resolve-blobs
tine repo pack --repo . --output run.pack
```

`tine repo migrate --to-v3` takes a `.tine` file in any format OpenTine writes
(v2, v4 or the default v5). `tine record --repo . -- CMD` stores the recorded
run in the repository as well when you add `--ref REF`, and moves REF to it.

Every v3 MCP tool has a CLI verb and vice versa, and the map is a CI gate. The
two surfaces differ in exactly four documented places, all of them trust
decisions: `promote` is unconditional on the CLI but opt-in over MCP,
`repo fork`/`repo resume` are confined to `experiments/*` only over MCP (whose
threat model is model-chosen refs, not an operator), CLI `--json` receipts are a
superset of the MCP return, and the CLI refuses non-finite evaluation scores at
the argument door. See
[REPOSITORY.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/REPOSITORY.md) for the table and the reasoning.

Python API:

```python
from opentine import Repo

repo = Repo.init(".")
blob = repo.put("blob", b"prompt")
assert repo.get(blob).body == b"prompt"
assert repo.fsck().ok
```

Object IDs are SHA-256 over object type, schema version, and canonical stored
bytes. Client-side redaction happens before canonicalization and hashing.
`fsck` recomputes IDs, validates typed links and refs, and detects event cycles.
Refs update with compare-and-swap semantics.

The two layers identify runs differently. A v3 repository id is a **content
hash**, so two identical forks deduplicate to one object. A v2 fork id names the
fork **act**: it is derived from the lineage, retained slice, branch, declared
intent, and a recorded nonce, stored in `metadata.fork`, and provable with
`verify_fork_id`, so forking the same point twice yields two distinct runs
instead of colliding. Both are always digests; a run id read from an untrusted
artifact never steers an output path.

The dependency-free trusted semantic kernel is kept at no more than 250
physical lines. `scripts/check_architecture.py` runs in CI and enforces three
gates: no production Python module may exceed 250 physical lines, `kernel.py`
may import nothing outside the standard library (the gate constrains what the
kernel depends on, not what depends on the kernel), and each of the `billing`,
`models`, `remote`, `repository`, and `trace` layers declares the layers it may
not import. `billing` may import none of `models`, `remote`, `repository`, or
`runtime`; `models` may import neither `remote` nor `repository`; `repository`
and `trace` may import neither `models` nor `remote`; and `remote` may not
import `models`.

The v2→v3 migrator preserves the exact original artifact as a legacy blob,
records its original integrity/signature result, rebuilds redacted v3 objects,
and stores an old→new ID map. A legacy signature is explicitly scoped to the
legacy blob; it is never presented as a signature over new v3 objects. Bad
integrity or a requested signature failure is refused unless
`--allow-unverified` is explicit. Because the legacy blob is byte-exact, it can
retain source secrets and should be reviewed before synchronization.

See [REPOSITORY.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/REPOSITORY.md) for object semantics and synchronization.

## Live agent recording

`Recorder` records code, dirty patch, environment, policy, budget, and pricing
manifests, then appends immutable events of seven kinds: `model`, `tool`,
`human`, `policy`, `approval`, `subagent`, and `error`. Record a failed step as
an `error` event rather than dropping it, so a partial run stays inspectable.
Code-capture failures are recorded explicitly rather than appearing as a clean
repository:

```python
from opentine import Recorder, Repo, TraceEvent

repo = Repo.open(".")
recording = Recorder.start(repo, ref="heads/main")
recording.append(
    TraceEvent(
        kind="model",
        timestamp=0,
        trace_id="trace",
        span_id="model-1",
        model="kimi-k3",
        inputs={"prompt": "hello"},
        outputs={"text": "hi"},
    )
)
run_id = recording.finalize()
evaluation = recording.evaluate({"quality": 0.9}, evaluator="judge")
recording.promote("production")
```

Importers normalize OpenTine traces, JSONL, and OpenTelemetry GenAI spans or
complete OTLP/JSON exports, including camelCase keys and typed `AnyValue`
attributes. Framework importers
best-effort normalize common serialized shapes from LangChain, LlamaIndex,
AutoGen, CrewAI, and OpenAI Agents logs. OTLP logs (`--format otel-logs`) and
Claude Code's own OTel traces import priced, and the session logs Claude Code,
Codex, Gemini CLI, Qwen Code and Pi keep for themselves import directly
(`claude-code-transcript`, `codex-session`, `gemini-session`, `qwen-session`,
`pi-session`).
Sessions [Entire](https://entire.io) recorded as `refs/entire/checkpoints/*`
(or on its older `entire/checkpoints/v1` branch) import from the git repository
itself (`--format entire`, `--all` for every checkpoint), and `tine export
--format entire` writes a run back in that layout. Cline and Roo Code task
histories import from VS Code's globalStorage (`cline-task`, `roo-task`).
`--format` defaults to `auto`, which recognizes each of these by shape.
`tine import` (see the CLI reference) is the shell-level front end for exactly
these importers.

### Live framework capture

Importing a serialized log is after the fact and only as complete as whatever
the framework wrote down. `opentine[langchain]` records a run *as it happens*
instead, through langchain-core's callback protocol — which LangChain and
LangGraph both dispatch, so one handler covers both:

```python
from opentine.integrations.langchain import OpenTineCallbackHandler
from opentine.repository import Repo

handler = OpenTineCallbackHandler(Repo.init("runs"))
graph.invoke({"question": "..."}, config={"callbacks": [handler]})
run_id = handler.run_id  # one .invoke() is one finalized v3 run
```

`run_id` becomes the callback `run_id` of each span, `parent_run_id` the parent
edge, the run's `name` the actor, and `LLMResult` token usage the run's usage —
the same mapping `framework_events` applies post hoc, recorded through the same
`TraceEvent` schema and the same `Recorder`. Nothing here is imported by
`import opentine`, so the extra is needed only to *use* the handler. CrewAI has
no live adapter yet: its event bus identifies work by object reference rather
than by a run/parent id pair, so its logs are still imported post hoc.

Export runs the other way with `to_otel_genai`, which renders any run — a v2
`Run`, a loaded `.tine` file, a v3 repository run from `repo.load_run(ref)`, or
a list of `TraceEvent`s — as GenAI spans in the same shape the importer reads,
and `to_otel_genai_document` wraps them in a complete OTLP/JSON export:

```python
from opentine import Repo, to_otel_genai_document

repo = Repo.open(".")
document = to_otel_genai_document(repo.load_run("heads/main"), service_name="agent")
```

Spans carry `gen_ai.operation.name`, request/response model, nanosecond
start/end times, trace/span/parent IDs, links for causal edges, and a span kind
per step (a model call is `CLIENT`, in-process work is `INTERNAL`). Content goes
out twice, so one document renders everywhere: `gen_ai.prompt` /
`gen_ai.completion` for readers that know the v1.27.0 conventions, and the
structured `gen_ai.input.messages` / `gen_ai.output.messages` arrays current
backends (Arize Phoenix, Langfuse) render, with the scope's `schemaUrl` naming
the v1.36.0 conventions they follow. Usage goes out in the current
conventions' shape — `input_tokens` / `output_tokens` totals that *include*
the `cache_read.input_tokens`, `cache_creation.input_tokens` and
`reasoning.output_tokens` sub-counts beside them — so any backend sees every
token a step consumed; what no convention spells (the 1-hour cache-write TTL,
an extra dimension) rides exactly in `opentine.usage`. Every key is spelled
once in `opentine.trace._genai_semconv` so import and export cannot drift.
Import and export are inverses: re-importing exported spans yields the events
they came from, usage included. Cost has no GenAI convention, so it travels
under the one documented `opentine.cost_usd` attribute (billing under
`opentine.billing`); the importer reads both back onto the event, so a priced run
comes home priced — the amount as the exact decimal string. Export is read-only
over provenance and writes nothing. The same document is one command away from a
terminal or a CI job: see `tine export` in the CLI reference.
Search, minimal causal context slices, semantic diff, fork/resume, evaluation,
and attestation are also available as MCP tools. Promotion is still **not**
exposed to a model by default: `promote_run` is registered only when the host
passes `allow_promotion=True`, and the shipped `opentine.mcp_server` never
passes it. Run content an MCP client reads is untrusted input, so text recorded
inside a run can ask a model to promote a run of an attacker's choosing;
creating a release gate stays an operator action. For the same reason MCP
fork/resume may only write `experiments/*` refs. Mainline `heads/*`,
`promotions/*`, `tags/*`, and remote-tracking refs are operator-only, so an MCP
call that names `heads/main` is refused.

Operators get all three writes on the command line, which is the point: the
person at the terminal is authenticated by having the shell, a model reached
over MCP is not.

```bash
tine key generate --hmac --output ~/.keys/release.hmac      # a strong shared secret
tine trust attest heads/main --signer release-manager --claim '{"kind":"approval"}' \
    --key-file ~/.keys/release.hmac --key-id release-2026   # signs the claim
tine eval score heads/main --evaluator judge --score quality=0.9 --score safety=1
tine trust promote heads/main --name production      # creates the release gate
tine trust promote <run-oid> --name production --expected-old <current-oid>  # moves it
tine repo verify heads/main --key-file ~/.keys/release.hmac \
    --signer release-manager --claim '{"kind":"approval"}'   # the release gate
```

Each takes a ref name or a run oid, resolves it, and makes one engine call, so a
CLI-written attestation is byte-identical to the MCP one. `promote` defaults to
*expect no existing ref*: moving a promotion that already exists requires
`--expected-old` naming the value being replaced, and there is no `--force`.
Adding the CLI verb does not widen the MCP surface — `allow_promotion` stays
`False` — it just stops the operator having to write Python to do their job.
Attestations are content-addressed, and from 0.9.0 they can also be **signed**:
give `attest`/`evaluate` a key (`--key-env`/`--key-file`/`--ed25519-key-file`,
exactly as `tine trust sign` takes one) and the signer label is bound to that key at
`tine-attest/1`, covering the target run, the claim, the signer, and the
evidence. `tine repo verify` checks one attestation or every attestation on a
run, with `tine verify`'s own verdicts (`verified`, `unsigned`, `no-key`,
`mismatch`, `error`) and the same fail-closed rule — `--require-signature` makes
an unsigned or mismatched approval exit non-zero. A CI gate should also name the
claim it is about (`--signer`, `--claim`): then one verified matching approval
passes, and no other attestation on the run can pass or block it.
Without a key nothing changes: the object written is byte-identical to what
0.3.0-0.8.1 wrote, the label is self-asserted, and the receipt prints
`unsigned`. MCP `attest_run` has no key options, deliberately — untrusted run
content must not be able to sign as an operator.

## Self-hosted remote

The minimal HTTP remote provides capability discovery, missing-object
negotiation, filtered/shallow fetch, resumable pack upload, and CAS ref updates.
The reference backend uses encrypted filesystem object storage and SQLite
metadata/audit records.

```bash
export TINE_REMOTE_TOKEN="$(openssl rand -hex 32)"
export TINE_KMS_KEY="$(openssl rand -base64 32)"
tine repo serve --root /srv/opentine --cert cert.pem --key-file key.pem
```

TLS is mandatory unless `--insecure-dev` is explicit, and `--insecure-dev`
binds a loopback `--host` only (`--insecure-dev-any-host` to override). Static bearer tokens are
for development; OIDC, reader/writer/admin RBAC, tenant namespaces, KMS key
providers, authorization, retention, audit, and admission-policy interfaces are
pluggable. The repository and extension seams are the enterprise foundation;
the bundled WSGI server is a bounded reference deployment for development and
small self-hosted installations, not a turnkey HA service, hosted control plane,
or payment product.

Audit rows use a serialized HMAC chain and authenticated head outside SQLite;
legacy rows require explicit trust-on-migration and remain reported as
`legacy-unverified`. The reference app derives the audit key from its local KMS
master. A custom KMS adapter must provide stable external audit-key derivation
(or an explicit audit key); startup fails closed rather than falling back to a
key beside the database. Interrupted post-commit anchor writes heal one step
forward only after the committed row authenticates; a cross-process lock spans
the commit and checkpoint update. Other anchor recovery requires an exact
`--reanchor-audit-head` value.
Protect the audit key, checkpoint, and backups.

```bash
tine share push https://runs.example --tenant team --repo .
tine share clone https://runs.example ./clone --tenant team
```

## Harnesses and tools

<p align="center">
  <img src="https://raw.githubusercontent.com/0xcircuitbreaker/opentine/main/docs/assets/readme-harnesses.svg" alt="An agent task runs through a harness (claude-code, codex, gemini, cursor, kimi-code, generic and 19 more) or an SDK (anthropic, openai, google, ollama) into a portable .tine file and .tine/ repository, which then supports replay --verify, fork and resume, repo-diff and repo-search, attest and promote" width="820" />
</p>

OpenTine can capture external CLI agents:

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

Process harnesses default to a one-hour wall timeout, 4-million-character total
output ceiling, and 10,000 parsed events. Override them with
`--harness-timeout`, `--harness-max-output`, `--harness-max-events`, and
`--harness-max-line-bytes`.

Filesystem, network, shell, Python, and harness execution use restrictive
policies. Tool schemas hide host-owned policy/resource parameters and runtime
dispatch rejects attempts by a model to override them; bind an explicit policy
in an application wrapper when enabling shell, Python, or filesystem writes.
Harnesses do not inherit the parent environment by default. Review
free-form model/tool output before sharing: credential redaction is typed and
path-aware, but no automatic redactor can prove arbitrary prose is secret-free.
Enabled shell/Python timeouts terminate the owned process group or Windows Job
Object and return only bounded partial output, with space reserved for stderr
diagnostics. These subprocess controls are resource boundaries, not an OS sandbox.
See [SECURITY_MODEL.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/SECURITY_MODEL.md).

## CLI Reference

`tine` ships 106 subcommands; `tine --help` lists the 59 everyday ones (the
porcelain first, then the command groups) and `tine help --all` lists every one,
including the low-level `tine repo` plumbing. Each one prints its own `--help`, which is
authoritative when this page has drifted. `tine --version` (`-V`) prints the
installed version.
Every subcommand and flag is listed in [docs/CLI-REFERENCE.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CLI-REFERENCE.md),
generated from the parser by `scripts/gen_cli_reference.py`. The old and canonical
spelling of every moved command is in [docs/CLI.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CLI.md), generated from the
alias table by `scripts/gen_cli_spellings.py`.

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
(see [SECURITY_MODEL.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/SECURITY_MODEL.md)).

**Command groups.** A group spelling is rewritten to the old verb before parsing,
so it takes the same flags and gives the same output and exit code; the old
top-level spellings keep working (deprecated ones print an opt-in notice until
1.0). `tine verify FILE` on a `tine share bundle` file runs
`tine share bundle verify FILE`. The full old -> new table is in
[docs/CLI.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CLI.md) and `tine help --json` (`aliases`).

Portable `.tine` artifacts:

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

Agent actions, storage:

```text
tine agent who --program rm --by agent,model        Which agents ran a program, grouped
tine agent who --host '*.amazonaws.com' --by agent  Which agents called a host
tine agent who --mcp 'github/create_*' --since 7d   Which agents used an MCP tool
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

Git for agent runs:

```text
tine repo integrate git install-hook [--global] [--push [--strict]]  Add Tine-Run trailers to commits made by recorded runs
tine repo integrate git note <commit> [run...]        Record runs on a commit under refs/notes/tine
tine log --commit <sha> | --pr <n>                    The runs behind a commit or a GitHub PR
tine agent blame src/app.py:42 [--git]                Which run, step, model and tool call wrote a line
tine bisect start <bad> <good> [--runs ...|--steps <run>]
tine bisect run --eval "pytest -q"                    Find the first bad run or step (or --score NAME>=X)
tine share remote add origin https://host/tenant      Named remotes; fetch/push/pull accept the name, push --all
tine share pull origin                                Fetch and fast-forward only
tine repo branch [-d] <name> [run]                    Branches are heads/* refs
tine tag <name> [run] [-s]                            Tag a run; -s signs it; tine trust verify-tag <name>
tine repo reflog [ref] / tine repo reset <ref> <run>  Every ref move is recorded and recoverable
tine repo config --list / alias.<name>                Porcelain settings, aliases and hooks (trust-gated)
tine log --graph --all --oneline                      The fork tree with model, status and cost
tine fork <run> --onto <model>                        Fork a run onto another model
tine cherry-pick <run>:<step> --onto <run>            Copy one step onto another run
tine fan-out <run> --vary model=a,b -- CMD ...        Fork N ways from one step, run them concurrently
tine run --parallel 4 --harness codex --prompt P      Run one invocation N times at once (--jobs, --budget)
tine repo worktree add <path> <ref> [--git]           An isolated directory per branch; list/remove/prune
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

### Capture every agent session automatically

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
a `.mcp.json` that starts opentine's MCP server with `--read-only`. It is never
written into `~/.claude`. The bundle is machine-local: its hooks name this
Python interpreter and the repository by absolute path (your user name and
directory layout included), and its files are written 0600. Export it on each
machine instead of sharing or publishing it.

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

Let an agent query this repository over MCP (read-only by default; client
configuration in [docs/CLI.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CLI.md#tine-mcp-serve)):

```text
tine mcp serve --repo .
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
([security review](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/security/otlp-grpc-review.md)):

```text
tine serve --otlp --otlp-port 4318
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 OTEL_EXPORTER_OTLP_PROTOCOL=http/json python my_agent.py
tine serve --otlp --otlp-protocol grpc --otlp-grpc-port 4317
```

Rewind the files a run changed to how they were after a step. It is a dry run
until `--apply`; only content the run recorded (whole-file writes, and edits
undone exactly) is restored, files it cannot recover are listed with the
reason, and a file you changed since the run is left alone unless `--force`:

```text
tine rewind 3f9c2a@12
tine rewind 3f9c2a@12 --apply
tine rewind run.tine --json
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

Make runs travel with the code. With `--push`, a pre-push hook adds the runs
named by `Tine-Run:` trailers in the commits you push to `refs/tine/bundle` on
the same remote; a failure only warns unless `--strict`. Teammates pull them
with `tine bundle fetch`:

```text
tine git install-hook --push --repo ~/runs
git push origin main
tine bundle fetch git@host:team/app.git --as origin --repo ~/runs
```

Share a run as one self-contained HTML page: header, prompt, usage and cost,
then every step with its inputs and outputs folded. It loads nothing from the
network, escapes every recorded string, caps huge fields, and is byte-identical
for the same run, so it can be attached to an issue or archived:

```text
tine export html 3f9c2a -o run.html
tine export html run.tine --open
```

Or browse runs interactively with `tine ui`: a read-only viewer served on
127.0.0.1 only (timeline, step details, workspace tree and diff at any step, run
DAG, fleet groups, verification states and file attribution). Every value is
re-redacted before it is served and the page makes no outbound request:

```text
tine ui                 # every run in the runs directory
tine ui 3f9c2a --open   # one run, opened in the browser
```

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
folders and dataset roots with the standard library alone (SPEC Part 8), and
`--format citation`/`ro-crate` make a run citable by its digest. `tine safety compliance
check` maps a run's evidence onto FRE 902(13)/(14), EU AI Act Art. 12/19/26 and
eIDAS profiles (draft — not legal advice, pending counsel review; see
[docs/compliance](https://github.com/0xcircuitbreaker/opentine/tree/main/docs/compliance/)).

Media models:

```text
tine media image "a lighthouse at dusk" --output img.png --save run.tine
tine media speech "hello" --output hello.mp3 --save run.tine
tine media transcribe meeting.m4a --save run.tine
```

Interoperability:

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
writes a portable v2 `.tine` artifact (refusing an existing file without
`--force`), `--repo PATH` records it into a v3 repository under a ref of
its own, `runs/<id>`, and leaves `heads/main` alone (`--ref` names another ref). Both may be given. It prints the resulting run id.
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
of which files the run's tool calls wrote (see [docs/CLI.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CLI.md#agent-trace-export-019)).

Machine-readable output:

```text
tine show|verify|ls|search|stats|cost|price ... --json
tine replay <run> --verify --json
tine diff <run_a> <run_b> [--json] [--exit-code]
tine import <trace> [--format FMT] [--save PATH] [--repo PATH] [--price] --json
tine tag <run> [--list] --json
tine pricing list|show|check|update ... --json
tine repo log|repo-show|repo-diff|repo-search|context ... --json
tine repo fork|repo-resume|attest|evaluate|promote ... --json
```

Scripts and agents that always want JSON can set it once:
`tine config set output.format json` (or `OPENTINE_OUTPUT=json`); `--text` then
forces the human rendering for one call. See [docs/CLI.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CLI.md).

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
`repo migrate --to-v3`, `fetch`, and `push` — take no `--json` flag *by design*: they are
machine reports with no human rendering to replace, so they always print bare
JSON. Their exact bytes predate the shared writer and are pinned by tests, so
they are left as they are rather than reformatted.
`tine tag --json` describes a *listing*: `--list` and
the implicit default (neither `--add` nor `--remove`) emit the same object, and
the mutating path refuses `--json` rather than dropping it. `tine diff` and `tine replay --verify` publish the same
`drift` object (`structural`, `accounting`, `only_source`, `only_replay`) from
one builder. With `--exit-code`, `tine diff` follows `git diff`: **0** when the
runs are identical, **1** when they differ, and never 2 — argparse keeps 2 for a
usage error. Without `--exit-code` a successful comparison always exits 0. A failure that stops the command producing a result stays human
text and a non-zero exit; a failure that *is* the result still comes out as the
object — `verify` reports a failed check as `"ok": false` and `cost` a breached
budget as `"over_budget": true`, both exiting 1.

Signed pricing catalogs:

```text
tine pricing list [--provider P] [--model M] [--at YYYY-MM-DD] [--json]
tine pricing show <provider> <model> [--at YYYY-MM-DD] [--json]
tine pricing check [path] [--allow-unsigned] [--json]
tine pricing update <file-or-https-url> [--output PATH] [--json]
```

All four take `--json`; every payload names the `catalog_id` and `catalog_hash`
it answered from, because a rate only means something against the catalog it
was read out of. A catalog that will not load stays human text and exits 1.

V3 repository:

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

A v3 verb takes a `repo-` prefix only where a legacy v2 verb already owns the
plain name — `show`, `search`, `diff`, `fork`, `resume`, `verify`. `context`, `attest`,
`evaluate`, and `promote` have no v2 namesake and stay unprefixed. The two
families are different stores: `tine fork` branches a `.tine` file, `tine
repo-fork` branches a run object and moves a repository ref.

Self-hosted remote:

```text
tine repo serve --root DIR --cert cert.pem --key-file key.pem [--insecure-dev] [--writer-promotes]
tine repo serve --root DIR [--tenant T] refs | delete-ref NAME [--expect OID] | associations OID
tine repo serve --root DIR [--tenant T] delete-objects OID... [--from FILE|-] [--dry-run]
tine repo serve --root DIR [--tenant T] purge [--grace-seconds N] [--dry-run]
tine share fetch <remote> --repo . [--tenant T] [--token-file PATH] [--ref R] [--depth N]
tine share push <remote> --repo . [--tenant T] [--token-file PATH] [--ref R] [--remote-ref R]
tine share clone <remote> <path> [--tenant T] [--token-file PATH] [--ref R] [--depth N]
```

Flag details that are easy to get wrong:

- `--from-step` accepts a decimal step index, a full step id, or a unique
  step-id prefix.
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

## Validation

```bash
uv sync --locked --all-extras
uv run ruff check .
uv run ruff format --check .
uv run python scripts/check_architecture.py
uv run pytest tests -m "not live and not live_harness" -q
uv build --no-build-isolation --sdist --wheel --out-dir dist
uv run python scripts/check_release_inventory.py dist
uv run python -m twine check dist/*
uv run python scripts/wheel_smoke.py
```

CI runs these gates on Linux, macOS, and Windows with Python 3.11–3.14. Live
provider and CLI-harness tests remain opt-in because they require credentials or
installed services.

Tagged releases reuse one validated wheel/sdist pair for GitHub and PyPI. PyPI
publication uses OIDC Trusted Publishing behind the protected `pypi` GitHub
environment; no long-lived package-index token is stored. See
[RELEASING.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/RELEASING.md) for the required one-time configuration and release
checklist.

## Documentation

[docs/README.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/README.md) indexes every page under `docs/`.

Start here:

- [GETTING_STARTED.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/GETTING_STARTED.md): install to a promoted v3 run, one command at a time.
- [CONCEPTS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CONCEPTS.md): the mental model — run graphs, digests, refs, verify/fork/diff.
- [CAPTURE.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/CAPTURE.md): capture the agent you already have, and export it back out.
- [API.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/API.md): the public Python surface, one line per name.

Reference:

- [CHANGELOG.md](https://github.com/0xcircuitbreaker/opentine/blob/main/CHANGELOG.md): release-level changes and compatibility.
- [SPEC.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/SPEC.md): the normative, byte-level format specification — written for someone implementing a reader, writer or verifier in another language.
- [DEPRECATION.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/DEPRECATION.md): the deprecation policy — old formats stay readable for ever; writer windows, wire negotiation, and how a CLI flag, exit code, `--json` shape or SPEC MUST may be deprecated.
- [conformance/](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/conformance/README.md): 1166 runnable conformance vectors for that specification, language-neutral, with a stdlib-only runner and an ~80-line adapter contract.
- [TINE_FORMAT.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/TINE_FORMAT.md): portable v2 and repository v3 boundaries.
- [PRICING.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/PRICING.md): signed catalogs and billing semantics.
- [REPOSITORY.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/REPOSITORY.md): objects, packs, migration, remote, and MCP.
- [PLUGINS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/PLUGINS.md): the entry-point plugin API, its loading rules and allow-list, and `tine agent experts`.
- [PROJECTS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/PROJECTS.md): project manifests, mirror-state host statements, the git object check and the `tine serve` project routes.
- [PROMPTS_AND_MEMORY.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/PROMPTS_AND_MEMORY.md): the signed prompt registry, team memory in MCP `recall`, `tine eval ci` and MCP tasks.
- [STORAGE.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/STORAGE.md): `tine serve` on S3 Object Lock or Azure immutable blobs, retention modes, legal holds, and FastCDC chunking with lazy fetch.
- [EVENTS.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/EVENTS.md): `tine repo op watch`, the remote's SSE event stream, and signed webhooks with a 20-line verifier.
- [SECURITY_MODEL.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/SECURITY_MODEL.md): trust, redaction, signing, and remote security.
- [RELEASING.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/RELEASING.md): trusted publication and release verification.
- [SUPPORT.md](https://github.com/0xcircuitbreaker/opentine/blob/main/SUPPORT.md): supported runtimes and support levels.
- [TROUBLESHOOTING.md](https://github.com/0xcircuitbreaker/opentine/blob/main/docs/TROUBLESHOOTING.md): common install, provider, and verification failures.
- [CONTRIBUTING.md](https://github.com/0xcircuitbreaker/opentine/blob/main/CONTRIBUTING.md): dev setup, the gate list, and the standing rules.

## Examples

`examples/` holds runnable scripts. Four of them need no API key, no provider
SDK, and no network, and `tests/test_examples_smoke.py` executes all four on
every test run so they cannot drift from the code:

```bash
python examples/v3_repository.py     # init, record, repo-fork, repo-diff, evaluate, attest, promote, fsck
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

## The Name

A **tine** is a prong of a fork. The `.tine` extension stores serialized run
graphs, and `tine` is the CLI command.

## Contributing

[CONTRIBUTING.md](https://github.com/0xcircuitbreaker/opentine/blob/main/CONTRIBUTING.md)
is the full guide — dev setup, the gate list, and the standing rules (the
250-line architecture gate, backwards compatibility with every release from
0.3.0 on, the git-shelling test contract, and why a new module must be tracked).
The short version:

```bash
git clone https://github.com/0xcircuitbreaker/opentine.git
cd opentine
uv sync --locked --all-extras
uv run pytest tests -m "not live and not live_harness"
uv run ruff check .
uv run ruff format --check .
uv run python scripts/check_architecture.py
```

That `pytest` marker selection is the one CI uses: `live` and `live_harness`
tests are deselected because they need provider credentials or an installed
agent CLI. Run the full local gate list from the Validation section above before
opening a pull request.

When Docker is available, `uv run python scripts/ci_docker.py` rehearses the
Ubuntu lane — the locked install, lint, the architecture and copy checks, format
check, the parallel and serial `pytest` passes, `uv build`, the release
inventory, `twine check` and the wheel smoke test — in one container per Python
version, defaulting to 3.11, 3.12, 3.13 and 3.14. `--python VERSION` is
repeatable and replaces that default set. GitHub Actions remains authoritative
for macOS and Windows.

Report bugs on the
[issue tracker](https://github.com/0xcircuitbreaker/opentine/issues). Report
vulnerabilities through [SECURITY.md](https://github.com/0xcircuitbreaker/opentine/blob/main/SECURITY.md),
not a public issue.

## License

Apache-2.0. See [LICENSE](https://github.com/0xcircuitbreaker/opentine/blob/main/LICENSE).
