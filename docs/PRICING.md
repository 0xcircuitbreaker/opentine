# Pricing and usage accounting

OpenTine records normalized consumption and estimates cost from a pinned,
effective-dated catalog. A provider response is not a final invoice: taxes,
credits, enterprise commitments, regional adjustments, rounding, and provider
post-processing may differ.

## Public records

`Usage` has exclusive `input`, `output`, `cache_read`, `cache_write_5m`,
`cache_write_1h`, and `reasoning` dimensions, an optional provider `total`, and
typed provider-specific `extra` dimensions. Exclusive buckets prevent cached or
reasoning tokens from being charged twice.

`BillingResult` reports one of `complete`, `partial`, `unknown`, or `unmetered`,
along with `amount_usd`, `known_subtotal_usd`, warnings, the calculation inputs,
catalog provenance, the applicable rate-card ID, and its effective date.

`RateCard` identifies one provider/model (plus aliases), effective range,
per-million-token rates, context thresholds, service modifiers or exact
service-specific rates, currency, source URLs, and verification date.
`PricingCatalog` performs deterministic provider + model + date resolution.

All arithmetic uses `Decimal`. The legacy numeric response field `cost` remains
the known USD subtotal for compatibility. For incomplete billing, `cost` can be
non-zero while `billing.amount_usd` is `null`.

A provider can promise a price only until a date (`guaranteed_through` on the card). A
later run keeps its amount and status, and `billing.warnings` says that the price may
have changed.

## Resolution and lifecycle

Resolution order is:

1. an explicit adapter/run `rates=` override, when the model check below allows it;
2. an explicitly selected catalog or `TINE_PRICING_CATALOG`;
3. an unsigned workspace `.tine/pricing.json`, when opted in with `OPENTINE_TRUST_WORKSPACE_PRICING=1`;
4. your own unsigned `$XDG_CONFIG_HOME/opentine/pricing.json`;
5. the newest signed catalog: the bundled snapshot, the one `tine pricing update` installed, or a
   signed user or workspace `pricing.json`;
6. an `unknown` result—never another provider's price.

A `rates=` override wins only when the model the provider reports resolves to the
same rate card as the model that was requested. If the provider echoes a
different model identifier, the override is discarded, the catalog card for the
*reported* model is used instead, and two warnings are appended: `provider
reported model 'X' for requested model 'Y'` and `explicit rates were ignored for
the different model`. When the catalog prices the reported model the status stays
`complete`, so a caller who encoded a negotiated rate is billed the list price
and learns of it only from `billing.warnings`—check them before trusting
`amount_usd`. When the catalog does not price it, the result is `unknown`; the
override is not reinstated either way. Equivalence is decided by resolved
rate-card ID, so a catalog alias, or Ollama's conventional `:latest` tag, still
counts as the same model. Rates given for a `-latest` name, such as
`mistral-large-latest`, always apply: the provider answers with the dated model
behind the name. An `unmetered` adapter keeps its override
unconditionally.

Supplying another server's `base_url=` to `OpenAI`, or setting `OPENAI_BASE_URL` to one,
selects the provider identity `openai-compatible` by default. OpenAI's own address,
spelled out, stays `openai`. Even if that endpoint exposes
a model named `gpt-4o`, OpenTine will report unknown pricing unless the caller
explicitly selects a provider or supplies a `rates=` override.

Later local layers win while effective dates remain deterministic. A local
catalog must have its own matching `catalog_id` hash; it may be unsigned so an
enterprise can express negotiated discounts or infrastructure costs without
altering the signed upstream snapshot.

### Time-of-day pricing (peak / off-peak)

`opentine-pricing/2` adds one optional field to a rate card, `schedule`: an
ordered list of windows, each naming the UTC hour ranges it covers, the days it
covers (`all`, `weekday`, or `weekend`), and the rates that replace the card's
base rates inside it. The first window covering a billing moment wins, ranges
are half-open (`01:00`–`04:00` excludes 04:00), and a range whose start is later
than its end wraps past midnight. A window's rates override only the dimensions
they name.

```json
"rates": {"input": "0.66", "cache_read": "0.022", "output": "1.98"},
"schedule": [
  {
    "id": "peak",
    "days": "weekday",
    "hours": [{"start": "01:00", "end": "04:00"}, {"start": "06:00", "end": "10:00"}],
    "rates": {"input": "1.32", "cache_read": "0.044", "output": "3.96"}
  }
]
```

The base `rates` are therefore the *out-of-window* price — for DeepSeek, the
off-peak one. Two defaults follow, and both are deliberate:

* A card with **no** `schedule` prices from `rates` at every hour, which is what
  every `opentine-pricing/1` card already meant. The field is additive by
  absence; no existing price moves.
* A scheduled card priced from a **date** with no time of day also prices from
  base rates. A day is not an instant, so there is no moment to place in a
  window.

The billing moment splits in two: its *date* selects the rate card
(`effective_from`/`effective_until`), its *time of day* selects the window.
`bill()` and `calculate()` accept a `datetime` for `effective_at`, and native
capture passes the capture instant. `tine pricing reprice --at DATE` pins the
card-selection date for the whole run — "what would this run cost under the
cards effective on DATE" — while each step's window still comes from that step's
own recorded `timestamp`, so a run spanning peak and off-peak is priced at both
rates rather than at one. Without `--at`, a step is carded on the day it was
recorded, falling back to today when a record carries no timestamp.

Both schemas load: the loader accepts `opentine-pricing/1` and
`opentine-pricing/2`, and an unsigned `/1` overlay still layers over the bundled
`/2` snapshot.

### Streamed calls and reported usage

Every price on this page is applied to usage the provider reports. An
OpenAI-compatible endpoint sends no usage chunk during a stream unless the
request carries `stream_options={"include_usage": True}`, so a rate card alone is
not enough to price a streamed call.

OpenTine adds that field by default for the providers `openai`,
`openai-compatible`, `qwen`, `xai`, `glm`, and `glm-cn`, and the `Kimi`,
`DeepSeek`, `Groq`, and `OpenRouter` adapters request it for themselves. The list
is an allowlist rather than a default because the field is not universally
accepted: Mistral answers it with HTTP 422 `extra_forbidden`, which fails the
whole call rather than losing a number. `Together`, `Mistral`, `Ministral`, and
`Hermes` therefore send nothing, as do `OpenAICompatible` and the local presets
that leave `default_include_usage` at `False`.

A streamed call to one of those adapters reports no usage at all, so the result
is `status: "unknown"`, `amount_usd: null`, `cost: 0.0`, and the warning
`provider did not report usage; cost is unknown`—even though this document
advertises rate cards for Together, Mistral, and Ministral. On an `unmetered`
adapter the status stays `unmetered` and the warning reads `provider did not
report usage; API cost remains unmetered`; the token counts are lost either way.
Non-streamed `complete()` calls are unaffected.

Pass `include_usage=True` to the adapter if your deployment does accept the
field, and confirm on a short streamed call that `billing.status` is not
`unknown` before relying on streamed cost. `LocalAI` and `KoboldCpp` request it
by default (both honour it). A Chat Completions stream emits one usage event,
the last, so a server that repeats cumulative usage on every chunk (vLLM
`--enable-force-include-usage`, `continuous_usage_stats`) cannot be counted
twice.

### Failed calls, broken streams and judges

- A model call that failed after it was sent (a timeout, a dropped connection, an
  HTTP 5xx) is `unknown`: the provider may have charged for it. One that was
  never sent, or that the provider refused with an HTTP 4xx before generating,
  is recorded as not billed.
- A stream that breaks off keeps the usage it had reported, as `partial`. Every
  adapter emits exactly one `usage` event. The exception carries the same counts
  in `opentine_response`.
- A judge call records its provider, model, usage and billing, so
  `tine pricing reprice` can price it.

### Which server was called

A vendor's prices apply only to the vendor's own addresses. A preset pointed at
any other address (`--base-url`, a `*_BASE_URL` variable, a media `base_url`) is
recorded as `openai-compatible`, `anthropic-compatible` or `google-compatible`,
which have no list price, so the cost is `unknown`. Pass `rates=` to price it, or
`provider=` to `OpenAI` and `Anthropic` if the gateway bills as that vendor.
Alibaba's China hosts are `qwen-cn`. Together's and xAI's US hosts bill at the
card's `us` rate, and `unknown` for a model whose card has none.

Cloud endpoints can cost more in one region than worldwide:

- On Bedrock, a model id without a prefix runs in the endpoint's own region and bills at
  the card's `regional` rate, as `us.` or `eu.` ids do. Only `global.` ids bill the list
  price. GovCloud regions are `bedrock-us-gov`, which has no card yet.
- On Vertex AI, Gemini at a location other than `global` needs a card with a `regional`
  rate. The bundled cards have none, so it is `unknown`.
- At `global`, Vertex AI lists its own prices for `gemini-2.5-pro`, `gemini-2.5-flash` and
  `gemini-3.5-flash`, and own Flex or Priority prices for some others. The cards hold the
  Gemini API's, so those calls are `unknown`.

A HAR file and `tine record` read OpenAI's, xAI's and Google's regional hosts the same way.

### OpenAI cache writes, cached media and tiers

- OpenAI prices 30-minute and 12-hour cache writes apart. They are recorded as
  `cache_write_5m` (the default lifetime) and `cache_write_1h` (the longer one).
- Cached audio and image input is `cache_read_audio` and `cache_read_image`, not
  `cache_read`; a card with no rate for them gives `partial`.
- On a data-residency host, a model released on or after 2026-03-05 whose card
  has no `regional` rate is `unknown`. An older model bills as listed.
- Priority, Fast and Ultrafast can be served at the standard rate instead, so
  when OpenAI's reply names no tier the result is `unknown`.
- Mistral counts audio input beside `prompt_tokens`; it is added to the total.
- Web searches, file searches and code runs that a reply lists are `requests:web_search`,
  `requests:file_search` and `requests:code_interpreter`. A Chat Completions request with
  `web_search_options` counts one search. Generated images are `requests:image_generation`
  and hosted shells `requests:shell`: their price depends on what the reply does not say,
  so a call with one is `partial`. Gemini's grounding searches, read from a HAR
  file or `tine record`, are `requests:google_search`. No bundled OpenAI or Gemini card
  has a rate for them, so such a call is `partial`: its tokens without the fee.
  OpenAI does not say what tools cost on a data-residency host, so a model with a
  `regional` rate is `partial` there too (`requests:web_search_regional`).
- A background response with a completion window of 2 or 8 hours bills less. It is recorded
  at the tier `background_2h` or `background_8h`, and is `unknown` until a card has it.
  A recorded fetch of such a response does not say which window it had: that is `unknown`
  too for the models OpenAI gives windows (GPT-6.3 Astra, GPT-6.2 Astra and Sol, GPT-6.1
  Terra and GPT-6 Luna), and for any model whose card has windows.
- A response is billed once. Polls that fetch it again in one HAR file or one `tine record`
  run (`GET /v1/responses/ID`) are recorded as `tool` steps without usage. Two calls are
  two calls, also when their replies carry one id.

### What a Claude response bills beside its tokens

One reader counts Claude's `usage` for live calls, `tine record` and every
import:

- A cache write total above its own 5-minute and 1-hour split keeps the
  remainder, as 5-minute writes.
- Web searches are a `requests:web_search` dimension. Any other counted server
  tool becomes `requests:<tool>`, and without a rate the result is `partial`.
  Web fetch has no charge of its own. Fast, batch and region multipliers apply
  to tokens, not to these fees.
- A compaction or advisor pass listed in `usage.iterations` is not in the
  response's top-level counts. Each is recorded as its own `model` step, an
  advisor at its own model's price. An advisor in a Priority or Fast response is
  priced at the standard rate (or the US rate).
- A copy of a response with zeroed counters, which Claude Code can write after
  it compacts a session, bills nothing.

### What a shown cost covers

`tine cost`, `tine show`, `tine ls` and `tine stats` say what a total leaves out:

| Shown | Meaning |
|---|---|
| `unknown` | no model call of the run has a price |
| `>= $1.230 (2 of 9 calls unpriced)` | the known part; the real cost is higher |
| `<$0.0001` | a real cost too small to print |
| `$0.0000` | free: a local model, or no model call |
| `$1.230 (1 of 9 calls priced after the promised date)` | the price may have changed |

Calls of subagents that an import left out count as unpriced calls of that run, unless
another run of the repository holds them. An agent file that was not read counts as one
call.

With `--json` the same objects carry `cost_status` (`complete`, `partial`, `unknown`),
`calls`, `unknown_calls`, `partial_calls` and `past_promise_calls`. A step that a fork
shares with its source counts once in `tine stats`. The token counts shown include image,
audio and video tokens (`all_total_tokens` in JSON); `total_tokens` stays the text-token
sum that signed cost statements hold.

### Costs that can still be wrong

These are known, and not fixed yet:

- **Claude Code** sessions: a run holds at most 3,000 events, so a plain import of a
  larger session leaves out the subagents that do not fit, and `tine import` says how many
  calls and tokens they had. `--fleet` keeps each one of up to 3,000 events as a run of
  its own. Agent files over
  256 MiB, or past 2 GiB together, are not read. A session with more than 3,000 events of
  its own is refused.
- **Gemini CLI** sessions: calls made by its subagents are not imported.
- **Qwen Code** sessions on an OpenAI-style server: reasoning tokens can count twice.
- **Pi** sessions: compaction and other side calls are not imported, and calls through
  `openai-codex`, `google-generative-ai`, `moonshotai` or `amazon-bedrock` are `unknown`.
- **Roo Code** tasks: after a failed request, usage can land on the wrong call.
- **LangChain** logs of OpenAI calls: cache writes are priced as plain input.
- **ATIF** files that hold only totals are `unknown`, with no warning that says why.
- **Codex**: compressed sessions (`.jsonl.zst`) are named, not read. `codex exec` runs are
  priced at the standard tier, also when Codex is set to a faster one.
- `tine record` sent to another server (`--upstream`, `*_BASE_URL`) still prices calls as
  the vendor's, and so does a HAR file whose calls are recognised by path alone.
- A cancelled call, and a score judge whose model call fails, record no cost.

### Re-pricing a recorded run (`tine pricing reprice`)

`tine pricing reprice` re-derives cost from what the run recorded. It prices every step
the capture itself billed as a model call — a `model` step, and also the `done`
step a `tine run --model … --prompt` run ends on, a `think` step beside tool
calls, or a refusal recorded as `error` — when the step carries usage, a
provider and a billing calculation; a harness's closing step carries no usage
and is not counted twice. The service tier recorded at capture
(`billing.calculation.service_tier`, or a harness step's `service_tier`) is
applied, so a Claude fast-mode call re-prices at its 2x modifier and a Priority,
Flex or US-geo call at its own. A call captured from a local provider (Ollama,
LM Studio, vLLM, `local-anthropic-compatible`, any local preset) re-prices as
`unmetered`, exactly as it was recorded — but only when the model carries no
`:cloud` / `-cloud` tag and the record carries positive evidence (the capture's
own `unmetered` verdict, or no billing inside a run the harness wrapper
captured: a billing-less step in any other run, such as one imported by 0.9.x
or through `Recorder.import_events`, prices `unknown`); an imported
trace or session log is never booked `unmetered` from its provider label (an
imported model call carries an explicit `unknown` record, every billing block
the source carried is dropped whatever its status, and a billing block with a
missing or unreadable status never counts as "no verdict"), so an imported local run prices `unknown`.
An imported step never keeps the source file's own cost either: the figure
moves to the `opentine.source_reported_cost` attribute and the step's cost comes
from the catalog (`--price`, or `tine pricing reprice` later). Ollama Cloud calls are `ollama-cloud`
and re-price `unknown` until a card covers them. A run captured with explicit
Ollama compute or token rates re-prices as `unmetered`, because those override
rates are not part of the record.

### Service tiers

A card's `service_modifiers` scale every dimension for a named tier. Tiers the
adapters and harnesses report: `regional` (OpenAI's regional-processing domains
for models released on or after 2026-03-05; Bedrock regional endpoints and
geographic inference-profile prefixes `us.` / `eu.` / `jp.` / `au.` / `apac.`;
Vertex multi-region and regional endpoints), `us` / `eu` (Anthropic
`inference_geo`, Foundry data zones, Fireworks' US host at 1.5x), `fast` /
`fast_us`, `priority` / `priority_us` / `priority_eu`, `flex`, `batch` /
`batch_regional` (on an OpenAI data-residency host a Priority or Flex call
bills `priority_regional` / `flex_regional`), and `offpeak` (Gemini's `ON_DEMAND_OFFPEAK` traffic type,
priced only where carded). A tier no card carries is reported `unknown`, never
priced at the standard rate.

### Provider-reported cost

OpenRouter's `usage.cost` and xAI's `cost_in_usd_ticks` were already read as
the provider's own figure; DeepInfra's `usage.estimated_cost` now is too. A
Bedrock model id's routing prefix (`global.`, `us.`, `eu.`, …) and `openai.`
are stripped before card lookup: `global.` prices at list, a geographic prefix
at the `regional` tier. Hosted vendors without a card (DeepInfra, Cerebras,
SambaNova, Upstage, Inception, NVIDIA, Hugging Face, Vercel, Cohere, Tinker) record
`unknown`, never a guessed price.

### Models newer than the bundled snapshot

The bundled snapshot is signed, so it can only gain cards when the release key
re-signs it — editing the file in place fails verification with `catalog id/hash
mismatch` and takes billing down with it. Until the next signed release, price a
newly launched model with an unsigned overlay.

The repository carries a ready-made three-card overlay at
`docs/pricing-overlay-claude-5.json`, covering `claude-opus-5`,
`claude-mythos-5` (Project Glasswing), and `claude-haiku-4-5`. It is present in a
source checkout and in the source distribution, but the wheel contains only the
`opentine` package, so `pip install opentine` does not put that file anywhere on
disk. A single-card overlay is reproduced here so the recipe works either way; it
carries that file's `claude-opus-5` rates without its `fast` service modifier or
its metadata:

```bash
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/opentine"
cat > "${XDG_CONFIG_HOME:-$HOME/.config}/opentine/pricing.json" <<'JSON'
{
  "schema": "opentine-pricing/1",
  "generated_at": "2026-07-25T00:00:00Z",
  "cards": [
    {
      "id": "anthropic:claude-opus-5:2026-06-24",
      "provider": "anthropic",
      "model": "claude-opus-5",
      "effective_from": "2026-06-24",
      "rates": {
        "input": "5",
        "output": "25",
        "reasoning": "25",
        "cache_read": "0.50",
        "cache_write_5m": "6.25",
        "cache_write_1h": "10"
      },
      "service_modifiers": {
        "batch": "0.5",
        "batch_us": "0.55",
        "us": "1.1"
      },
      "source_urls": [
        "https://platform.claude.com/docs/en/about-claude/pricing"
      ],
      "verified_at": "2026-07-25"
    }
  ],
  "catalog_id": "sha256:affafa21b064e5f30592383bbc2cad164d6ce38c2d1dd8eb7df6e06511b7341a"
}
JSON
tine pricing show anthropic claude-opus-5
```

For OpenAI `gpt-6.3-astra`, `docs/pricing-overlay-gpt-6.3-astra.json` is a
one-card overlay in the same shape as the `gpt-6-astra` card: the 272K
long-context threshold and the Batch modifier. Copy it to the same path
(`${XDG_CONFIG_HOME:-$HOME/.config}/opentine/pricing.json`; merge its card into
an overlay you already have, and recompute `catalog_id` if you edit it). It has
no `fast` modifier: OpenAI lists Fast mode as supported for the model but
publishes no Fast price on its model page, so Fast requests stay `unknown`
rather than priced at a guessed multiplier.

A workspace overlay at `.tine/pricing.json` takes the same content and outranks
the user one — but only when you opt in. It comes from the current directory, so
a cloned checkout can ship one, and an unsigned overlay could price any model at
$0 and disarm every `max_cost` budget. From 0.9.2 it is **ignored** (with a
note on stderr) unless it is validly signed by a trusted key or
`OPENTINE_TRUST_WORKSPACE_PRICING=1` is set (`1`/`true`/`yes`/`on`).
A signed overlay older than the newest signed catalog already in use (bundled or
installed) is skipped with a notice too: every release catalog ever shipped still
verifies under the release key, so an old one checked into a project would
otherwise roll prices back. Two different catalogs signed with the same
`generated_at` cannot replace each other, at load or at `tine pricing update`.
A rate card's `currency` must be an ISO 4217 code (`USD`, three capitals).

An overlay carries its own `catalog_id`, so recompute it after any edit. The
stored value is the **`sha256:`-prefixed** digest, not the bare hex that
`catalog_hash()` returns — storing the bare hex fails every load with `catalog
id/hash mismatch`, which takes all billing down rather than just the overlay:

```python
from opentine.billing.catalog import catalog_hash
data.pop("catalog_id", None)
data["catalog_id"] = f"sha256:{catalog_hash(data)}"   # note the prefix
```

Note that a merged catalog reports `signed=false` once any layer is unsigned; the
bundled layer's own signature is still verified and enforced on load.

Prices are never downloaded during inference. Catalog updates are explicit and
must verify their Ed25519 signature before installation, and a catalog older
(`generated_at`) than the bundled snapshot or the one it would replace is
refused, so an update can never roll prices back. A signed user catalog older
than the bundled one (say, left over from before an upgrade) is skipped at load. One
dated more than a day ahead is refused too.

Without an argument `tine pricing update` fetches the catalog the project publishes in
its GitHub repository; nothing else ever fetches it. It is installed as
`pricing-signed.json`, beside your own `pricing.json`, which it never changes. The newest
signed catalog replaces older signed ones as a whole, so a price it withdraws is no
longer used; your own overlay still applies on top. `pricing list`, `pricing show` and
`tine cost` show when a price was last checked. A run after a price ended says `this
price ended on DATE`, and its cost stays unknown.

```bash
tine pricing update
tine pricing list
tine pricing show anthropic claude-sonnet-5 --at 2026-08-31
tine pricing check /path/to/catalog.json
tine pricing update https://trusted.example/pricing.json
```

The digest-covered run manifest pins the resolved catalog ID/hash, each
underlying layer's ID/hash/signature metadata, the selected rate card, effective
date, normalized usage, rates, context rule, currency conversion, and service
modifier. Signed catalogs can therefore update independently of package
releases without making an old run depend on today's catalog.

## Frontier snapshot

The bundled snapshot generated on 2026-07-20 includes these required frontier
cards (USD per million tokens):

| Family | Input | Cache read | Output | Other rules |
|---|---:|---:|---:|---|
| GPT-6 Astra | 10.00 | 1.00 | 50.00 | cache writes 12.50; >272K input multipliers (whole request); batch/flex 0.5x; fast 2x |
| GPT-5.6 Sol (`gpt-5.6`) | 5.00 | 0.50 | 30.00 | cache writes; >272K input multipliers; batch/flex/priority |
| GPT-5.6 Terra | 2.50 | 0.25 | 15.00 | same dimensions and threshold rules |
| GPT-5.6 Luna | 1.00 | 0.10 | 6.00 | same dimensions and threshold rules |
| Claude Fable 5.1 | 10.00 | **0.25** | 50.00 | 5m write 12.50; 1h write 20.00; US inference 1.1x; no fast mode |
| Claude Fable 5 | 10.00 | 1.00 | 50.00 | 5m write 12.50; 1h write 20.00; US inference 1.1x |
| Claude Opus 4.5–4.8 | 5.00 | 0.50 | 25.00 | exact model IDs; 5m write 6.25; 1h write 10.00; 4.6+ US inference 1.1x |
| Claude Sonnet 5 | 2.00 | 0.20 | 10.00 | launch price, now standard; US inference 1.1x |

Claude Sonnet 5's scheduled 2026-09-01 rise to $3/$15 was cancelled by Anthropic
and never entered the catalog; the $2/$10 card runs from 2026-06-30 with no end.

Claude Fable 5.1 and Claude Mythos 5.1 are the only models whose cache hits cost
0.025x base input rather than the family-wide 0.1x. Every card states
`cache_read` outright and nothing derives it from `input`, so the published
$0.25/MTok is what bills; no family rule can override it. Fable 5.1 has no fast
mode (that tier covers Claude Opus 5 and Opus 4.8), so no `fast` modifier is
carded and a fast-tier request stays visibly unknown.

GPT-6 Astra's >272K threshold is request-scoped upstream — "priced at 2x input and
cache rates and 1.5x output for the full request" — and `context_thresholds` are
applied the same way: crossing the line replaces the base rates for every
dimension of the whole call, not just for the tokens above it. No priority-tier
price is published for Astra, so that tier is left uncarded rather than guessed.

The catalog also contains provider-scoped cards for current defaults and
frontier families from Kimi, DeepSeek, Google Gemini, Grok/xAI, GLM/Z.AI, Qwen,
Groq, Together, Mistral/Ministral, Meta (Muse), MiniMax, StepFun, Xiaomi MiMo
and Fireworks, and cloud namespaces `bedrock` (global endpoints at first-party
list, regional 1.1x), `vertex` (Claude; regional and multi-region 1.1x) and
`foundry` (Claude at Anthropic's rates with the US Data Zone at 1.1x; Azure
OpenAI GPT-6 with Data Zone US 1.1x and EU 1.2x). The 0.11.0 snapshot holds 224
signed cards, verified 2026-10-15. Use `tine pricing
list` for the exact effective records rather than copying rates into code.
Current exact cards include Claude Opus 5.5, Sonnet 5.5, Haiku 5.5, Fable 5.1
and Mythos 5.1, GPT-6.1 Sol, GPT-6 Astra/Sol/Luna and the GPT-5.6 family, Kimi K3
(with cache writes), GLM-5.3 and 5.3-Flash/FlashX, Gemini 3.8/3.7/3.6 Flash,
Grok 4.7, Qwen 3.8 Max/2.4T-A95B/27B/Flash/Omni-Flash, DeepSeek V4.1-Flash and
V4 Pro (priced peak/off-peak, with Chinese public holidays off-peak), and
current Mistral/Ministral families. The catalog is not an allowlist: any model
identifier runs, and a model without an exact card is reported as `unknown`
instead of getting a guessed price.
Direct Nous/Hermes rates are dynamic in the upstream service, so that card is
intentionally `unknown` until a local overlay supplies a price.

The current snapshot includes Kimi K3 ($3 input, $0.30 cache hit, and $15
output per MTok), Gemini 3.5 Flash, GLM-5.2, DeepSeek V4
Pro/Flash, and the current DeepSeek `deepseek-chat`/`deepseek-reasoner` aliases.
Gemini audio and cached-audio tokens remain separate dimensions, and exact
Batch/Flex/Priority rates are pinned where a scalar modifier would be wrong.
Grok 4.5 and 4.3 apply xAI's higher rate to every token dimension once total
prompt input exceeds 200K. Alibaba's proprietary `qwen-plus` is intentionally
not aliased to the distinct `qwen3.6-27b` card; it remains visibly unpriced until
its region-, context-, and thinking-mode-dependent rates are represented.
Qwen3.7-Max's pay-as-you-go promotion is effective-dated through 2026-07-23;
explicit 5-minute cache writes/hits and automatic implicit-cache hits retain
their distinct provider rates. Qwen3.8-Max, Qwen3.8-27B, and Qwen3.8-Flash carry
the same two-tier cache shape: the base `cache_read` is the automatic implicit
hit and the `explicit_cache` service tier carries the explicit hit rate (equal to
the implicit rate on Qwen3.8-Flash, which the vendor prices identically).
Alibaba publishes no availability date for the Qwen3.8-27B and Qwen3.8-Flash
hosted prices, so those cards begin on the day the price was confirmed rather
than being backdated over an unsourced window.

`qwen3.8-flash-next` is deliberately **held** — not carded and not aliased.
`qwencloud.com/models/qwen3.8-flash-next` returns HTTP 404 and the model is
open-weight only; the hosted, priced model is the distinct `qwen3.8-flash`
("Qwen3.8-Flash is the official version based on Qwen3.8-Flash-Next with more
production features"). Aliasing the two would attach a hosted price to a model
that has none, so a `qwen3.8-flash-next` run reports cost `unknown` until a local
overlay supplies a price.
### Held pending a re-signed catalog (2026-11-30)

These models route correctly today (the wire rules default safely for unlisted
names) but are **not carded**: the bundled catalog is Ed25519-signed and was not
re-signed, so they report cost `unknown` until a signed release or a local
overlay supplies prices. Vendor-confirmed rates, per MTok:

- Anthropic `claude-fable-5-2`, `claude-mythos-5-2` (2026-11-09): $8 input,
  $40 output, 5m write $10, 1h write $16, cache hit $0.20; Batch $4/$20; fast
  $16/$80. Opus 4.8 fast mode is scheduled for removal on 2026-11-30.
- OpenAI `gpt-6.2-astra` ($8 / $0.40 cached / $40) and `gpt-6.2-sol`
  ($2 / $0.10 / $10), both 2x input and 1.5x output above 272K input; promotional
  healthcare and law variants; `gpt-6-cyber`, `gpt-6-rosalind`.
- Alibaba `qwen4-max`: $1.50 in / $4.50 out (Singapore); cache rates are
  console-only and are not guessed. `qwen4-max-preview` is retired and routes to
  `qwen4-max`.
- Thinking Machines Inkling (Tinker): see the 2026-12-07 list below; an
  inference base URL is now documented and the `tinker` adapter is wired.

### Held pending a re-signed catalog (2026-12-07)

Confirmed against vendor pages on 2026-12-07; none is carded, so each reports
cost `unknown` until a signed release or a local overlay supplies its rates.
Per MTok unless noted:

- OpenAI `gpt-6.2-astra`: $8 / $0.40 cached / $40; above 272K input $16 /
  $0.80 / $60. `gpt-6.2-sol`: $2 / $0.10 / $10; above 272K $4 / $0.20 / $15.
  Both: 1,050,000 context (922,000 max input), 128,000 max output; background
  completion windows 2h -30% and 8h -40% (beta); no Flex.
  `gpt-6.2-astra-healthcare` and `gpt-6.2-sol-healthcare` (2026-11-24,
  Responses only): the same rates as their base models, no background discount
  listed. `gpt-6-cyber` (2026-11-05, Trusted Access): $20 / $2 / $100; above
  272K $40 / $4 / $150. `chat-latest` (moving alias, 2026-11-24 snapshot):
  $5 / $0.50 / $30, no long-context rate listed.
- OpenAI images `gpt-image-2.6-sunburst` and `gpt-image-2.6-flare`
  (2026-11-04): text in $5 / cached $1.25; image in $8 / cached $2 (cached only
  for images generated through Responses); image out $30; no per-image price.
- OpenAI Live `gpt-live-1.1` and `gpt-live-1`: $0.05/min active, $0.02/min
  standby, billed per second. Not token-priced, and the Live API is not wired.
- Alibaba `qwen4-35b-a3b` (2026-12-04, International): $0.06 in / $0.36 out,
  implicit cache $0.003, explicit cache write $0.075 (5 min) or $0.12 (1 h),
  explicit cache read $0.003; 1M context, 128K output (256K thinking). Region
  not stated on the vendor page. `qwen4-max`: $1.50 / $4.50 (International, the
  same in thinking and non-thinking modes), implicit cache hit $0.075, 262,144
  max output; Global-scope prices are not published.
- Thinking Machines Tinker (`tinker` adapter): `thinkingmachines/Inkling-2-Mini`
  and its `:peft:262144` variant $0.15 / $0.015 cached / $0.50 sample output;
  `thinkingmachines/Inkling-2-Mini:peft:65536:free` $0 (rate limited);
  `thinkingmachines/Inkling-2-Small` $0.30 / $0.03 / $1.00. Training prices are
  not run costs and are not listed. Inkling (retiring 2026-12-14) is not added.
- Google `gemini-4-carbon` $4 / $20 (from 2026-12-01; `gemini-4-argon` routes to
  it 2026-12-15); `gemini-4-neon` $3 / $15; `gemini-4-hydrogen` $1.50 / $7.50;
  `gemini-omni-1.2-flash` video output $12 (`gemini-omni-1.1-flash` routes to it
  from 2026-12-10). `gemini-4-live` is priced as `gemini-3.8-live`.
- MiniMax `MiniMax-M4`: $0.80 / $3.10 / $0.05 cache read.
- Anthropic Haiku 5.5 is tiered by prompt size (up to 100K: $0.10 in, $0.50
  out; above: $0.50 / $2.50); a re-signed card must model that tier.

### Held pending a re-signed catalog (2026-12-16)

Confirmed against
<https://developers.openai.com/api/docs/models/gpt-6.3-astra.md> on 2026-12-16;
not carded, so it reports cost `unknown` until a signed release or a local
overlay (`docs/pricing-overlay-gpt-6.3-astra.json`) supplies its rates. Per MTok:

- OpenAI `gpt-6.3-astra`: $8 input / $0.40 cached / $40 output, cache write
  $10; requests with more than 272K input tokens $16 / $0.80 / $60 (no
  long-context cache-write rate is published). Batch 50%. Fast mode supported
  (no price published); Ultrafast not supported. 1,050,000 context (922,000 max
  input), 128,000 max output; knowledge cutoff 2026-05-18; text, image and audio
  in, text out; Chat Completions, Responses and Batch. Reasoning effort `low`,
  `medium`, `high`, `xhigh`, `max` (pass `reasoning_effort=` to `OpenAI(...)`).

The direct GLM adapter prices the Z.AI global endpoint; a China-region key uses
provider identity `glm-cn` and remains visibly unpriced unless a regional local
overlay is supplied. That miss now carries a warning naming the endpoint and the
overlay remedy, so it reads as a deliberate hold rather than a stale catalog; the
status stays `unknown` and no amount is invented, so completeness gates are
unaffected. Supplying an overlay or an explicit rate override silences it.

Anthropic's adapter sends an explicit `inference_geo` when configured and uses
the geography reported in response usage for billing. US-only inference on
supported current models applies the documented 1.1x multiplier across input,
output, cache writes, and cache reads; it composes with the Batch discount.
GPT-4o's May launch, August price cut, and October prompt-cache discount are
separate effective records, so historical runs do not receive backdated rates.
Mistral records use the provider's API IDs (`mistral-large-2512`,
`mistral-small-2603`, `mistral-medium-3-5`, and `ministral-14b-2512`) while the
documented `*-latest` names remain aliases.
Kimi Batch requests use the provider's exact per-dimension rates rather than a
rounded scalar discount. Groq Flex/on-demand tiers retain their documented
real-time prices, Llama Batch receives its 50% discount, and public-tier model
shutdown dates are recorded as lifecycle metadata. Cards remain priceable for
enterprise committed-spend customers, whom Groq explicitly exempts.

Release maintainers sign snapshots with
`python -m scripts.sign_pricing_catalog ... --key /secure/private.pem --key-id ...`.
It first runs `scripts/check_pricing_catalog.py` and signs nothing that fails: a card
that ends within 45 days with no successor, a price promise or review date that is near,
a default model about to shut down, a price not read for 60 days, or a date in the
future. A daily CI job runs the same check and compares the cards with the providers'
price pages.
Private release keys must remain outside the source tree; old public keys stay
trusted after a public release unless they are explicitly revoked. The `r3` key
is the first public OpenTine catalog trust anchor; unpublished pre-release keys
were retired before v0.3.0 because durable private-key custody could not be
demonstrated.

Primary rate sources are linked on every card, including the
[OpenAI model catalog](https://developers.openai.com/api/docs/models),
[Anthropic pricing](https://platform.claude.com/docs/en/about-claude/pricing),
[Kimi models and pricing](https://platform.kimi.ai/docs/models),
[DeepSeek pricing](https://api-docs.deepseek.com/quick_start/pricing/),
[Gemini pricing](https://ai.google.dev/gemini-api/docs/pricing),
[xAI pricing](https://docs.x.ai/developers/pricing),
[Z.AI pricing](https://docs.z.ai/guides/overview/pricing), and
[Alibaba Model Studio pricing](https://www.alibabacloud.com/help/en/model-studio/model-pricing).

## Media, voice and omni models

A rate card prices token dimensions per million tokens, as before. Schema
`opentine-pricing/3` adds two optional fields. `units` maps a dimension to its
unit — `image`, `second`, `minute`, `character` or `request` — and that
dimension's rate is per unit
(`{"rates": {"images:1024x1024:high": "0.17"}, "units": {"images:1024x1024:high": "image"}}`).
`same_rate_as` names a dimension the vendor bills like another
(`{"input_video": "input"}`); it is never inferred.

Media dimensions: per-modality tokens `input_image`, `input_audio`,
`input_video`, `output_image`, `output_audio`, `output_video` (split out of
`input`/`output`), and per-unit `images[:variant]`, `video_seconds[:variant]`,
`audio_input_seconds`, `audio_output_seconds`, `audio_minutes`,
`tts_characters`, `realtime_minutes`, `requests`. A dimension the card does not
price makes the result `partial` with a "missing rates" warning — media is
never billed at the text rate. A per-unit dimension (or its `:variant`) is
priced only in the unit the card states: a card that prices one without a
`units` entry is refused at load, and a /1 or /2 catalog carrying per-unit
rate names is refused. Older catalogs (/1, /2) cannot carry these
fields, and a 0.10 reader refuses a /3 catalog. Gemini image and video *input*
stay in the `input` bucket (they bill at the text rate on every model except
Live).

`tine media speech` has no default model. OpenAI shuts down `gpt-4o-mini-tts`,
`tts-1` and `tts-1-hd` on 2027-01-06
([deprecations](https://developers.openai.com/api/docs/deprecations)). Its replacement,
`gpt-realtime-2.1-mini`, works only over the Realtime API, which OpenTine does
not call, so name a model with `--model`, on a compatible server with `--base-url`.

## Local infrastructure rates

Ollama and other local adapters preserve usage while reporting `unmetered` API
cost by default, at capture and when `tine pricing reprice` re-prices the run. Optional input/output token rates and compute-second rates let
a workspace estimate infrastructure cost. `unmetered` means “no metered API
price,” not “the hardware is free.”

Normal cost budgets warn and continue using the known subtotal. Set
`Budget(strict_cost=True)` to halt before the next model call once any hosted
price or observed usage dimension becomes indeterminate.
