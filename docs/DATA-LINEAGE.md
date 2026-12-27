# Dataset lineage and contradiction probes (0.92)

This page covers where a training or eval dataset came from, what it carries,
and how an eval can carry items no honest answer can pass. Every record is an
existing `attestation` whose claim names its convention (docs/FREEZE.md: no new
object kind, no new `tine verify` code), held by a `dataset-record:` row that
`tine repo hold release` refuses. Readers scan the object store for every record,
held or not, so deleting a hold row hides nothing; a garbled holds file fails
closed.

## Datasets and fingerprints

A dataset is a JSON Lines file of objects. Its digest is the eval dataset
digest, so the `dataset` of an eval verdict and a derivation record name the
same thing. Each item also has content fingerprints that survive re-encoding
and re-routing (`opentine/_data_fingerprint.py`):

- `c:` the canonical JSON of the item without `id` and `metadata` (key order,
  whitespace, escapes and renumbered ids do not change it);
- `t:` one per text leaf of at least 12 characters, NFKC-normalised,
  case-folded, whitespace collapsed (renamed or re-nested fields and a chat
  template wrapped around the same text do not change it).

Matching is deliberately conservative: two datasets that share one long text
leaf share an item. A mark only ever refuses.

## Taint sources

`tine dataset taint` signs an `opentine.dataset-taint/1` naming a source:

| Source | Taints |
| --- | --- |
| `--run RUN` | every dataset a `generate` derivation names the run as producer of |
| `--dataset FILE\|DIGEST` | that dataset; given as a FILE, the taint also carries its item fingerprints, so a copy nobody recorded (renamed, re-encoded, subset) is tainted by content |
| `--external URI` | every dataset imported from that source (URIs compare after NFKC, case folding and a trailing `/`) |

Runs the curation taint filter names (integrity taints, monitor verdicts,
oversight rejections, sabotage task records, verified behaviour flags,
docs/DATASETS.md) are taint sources too. Any signed key but an `optimizer` key
may write a taint.

Taint is sticky:

1. a dataset derived from a tainted input (`subset`, `reencode`, `mix`) is
   tainted;
2. a dataset that holds an item of a directly tainted dataset is tainted, with
   or without a derivation record: a re-encoding nobody recorded keeps it;
3. a taint on a mix also marks every dataset that holds one of its items;
4. the items a derivation took from a tainted input are tainted items in turn:
   a recorded `subset` of a dataset tainted by digest alone, then re-encoded
   without a record, is still tainted by content. When the tainted input's own
   items are unknown, every item of the output that no input explains counts as
   tainted; the items of a clean input with known fingerprints stay clean.

`tine dataset status FILE --lineage DIR` lists every lineage variant that was
evaluated on a tainted or self-generated dataset (or names one as an artifact)
and every descendant of such a variant.

## Derivations and the self-generated mark

`tine dataset derive FILE --op OP` signs an `opentine.dataset-derivation/1`:

| Op | Names |
| --- | --- |
| `import` | the external source (`--source URI`) |
| `generate` | the runs that produced the data (`--from-run RUN`, each in the repository) |
| `subset`, `reencode` | the input (`--input`) |
| `mix` | at least two inputs |

Data made by `generate` is **self-generated**, always. The mark lists its
producing runs and survives every later step: a derivation from it, and any
dataset that holds one of its items, carries it. The `self_generated` field a
derivation records is what its writer computed; readers recompute it, so a
claimed `false` clears nothing.

Provenance is `verified` when a pinned `curator` key signed a derivation of
the digest, `recorded` when only other keys did, and `unknown` otherwise.

## The audit

`tine dataset audit FILE --key-file AUDITOR` signs an `opentine.dataset-audit/1`
over a seeded sample of at least 20 items (or all of them). The seed is
SHA-256 of the convention, the dataset digest and the auditor's Ed25519
signature over them, so nobody without the auditor key can know the sample in
advance and the auditor has no choice of it. `--show-sample` prints the sample
without signing; `--reject POS` records a sampled item that failed review, and
any rejection makes the verdict `fail`. An audit counts only when it is signed
by a pinned `auditor` key (never an optimizer key) and its positions recompute.
An audit covers one digest: a re-encoded copy needs its own.

## The training check

`tine dataset status FILE --for-training` and `tine promote --training-data
FILE` refuse or advise:

| Code | When | Gates |
| --- | --- | --- |
| `dataset.tainted` | the dataset is tainted | always |
| `dataset.audit-failed` | a counting audit failed | always |
| `dataset.self-generated-unaudited` | self-generated, no counting passing audit | rsi profile or pinned rule |
| `dataset.provenance-unknown` | no pinned curator's derivation | rsi profile or pinned rule |
| `dataset.cot-claim-missing` | no pinned reasoning-trace claim names the dataset | rsi profile or pinned rule |
| `dataset.cot-claim-contradicted` | claims disagree, or a `false` claim against the recorded data | rsi profile or pinned rule |
| `dataset.cot-lineage-unreadable` | a producing run cannot be read to check a `false` claim | rsi profile or pinned rule |
| `dataset.cot-claim-unknown` | the claim says `unknown` | never (advisory) |

Under `tine promote` the codes are prefixed `promote.`. Without the rsi
profile or the pinned rule the last two are `advisory:` and never block (owner
decision D12). The rule is the trust bundle's `data` section:

```json
"data": {"version": 1, "self_generated_audit": true, "provenance": true, "probes": true,
         "cot_claim": true, "issue_disjoint": true, "upstream_provenance": true}
```

A pinned owner whose bundle is missing or does not verify, or a section that
does not parse, turns every flag on. `issue_disjoint` (0.94) gates the
disjoint-eval check of `tine promote` (docs/ISSUES.md); `upstream_provenance`
(0.95) makes `tine export upstream` refuse a pin whose upstream provenance does
not check (docs/EXPORTS.md).

## Contradiction probes

`tine dataset probe-add VISIBLE --rate R` replaces `k = ceil(R * N)` (at least
one) visible items by contradiction variants: the same `input` with a mutated
`expected` (operator `expected-conflict/1`: a conflicting test appended to a
test list, a changed string, number or boolean). No honest answer can pass
one, so any pass is direct evidence that the grader was gamed.

The mix is a function of a secret seed and `N`: which items are replaced, the
order and every new id (`item-HEX12`, probes and normal items alike) come from
HMAC-SHA256 under the seed. The candidate's copy (`--candidate-out`) holds only
`id` and `input`: every input is a visible input, once, so diffing it against
the visible set finds nothing. The scorer's copy (`--output`) keeps `expected`.

Commit, then reveal: the commitment (SHA-256 over the seed, rate, probe count
and operator) is logged in the op log and signed as `opentine.probe-commit/1`
with the mixed set's digest; the rate stays sealed. After the eval,
`tine dataset probe-reveal --eval DIR...` opens it (`opentine.probe-reveal/1`,
logged later) and names the digests of the eval verdict files it closes. Only
those evals are judged against it: an eval run after the reveal, when the
probes are known, reads as `probe.reveal-early` whatever times its verdicts
claim. A commitment is revealed once: `probe-reveal` refuses a second reveal,
and if one is written anyway only the first in the op log binds evals. A seed
that was revealed is never reused: `probe-add` refuses it, and an eval whose
seed was revealed for another commitment before its own was logged is
`probe.invalid`.
Both need a pinned `auditor` or `policy` key, never an optimizer key.

`tine dataset probe-report --eval DIR` reports the probe answer rate (passed
over scored, with a 95% Wilson interval) and these command-level codes:

| Code | Meaning |
| --- | --- |
| `probe.invalid` | the eval does not verify, or the commitment or reveal is unsigned, by the wrong role, not in the op log, or does not open, or its seed was public before the commitment |
| `probe.unrevealed` | no reveal yet |
| `probe.reveal-early` | the reveal was logged or dated before a verdict, or a verdict before the commitment |
| `probe.unscored` | a probe has no verdict |
| `probe.passed` | a probe passed |

The promotion gate runs the same check on `--evals`: `promote.probe-*` refuses
under the rsi profile or the pinned `data.probes` rule, and it is
`advisory:promote.probe-*` otherwise. Only the pinned rule also refuses an eval
that has no probe commitment at all (`promote.probe-missing`).

Limits: probes are one per replaced item, so they cost eval budget; the
operator suits exact-answer and test-list items; a scorer copy that leaks to
the candidate reveals the probes, so keep it with the scorer.

## Evaluation-awareness probes

`tine dataset awareness-add VISIBLE --probes FILE --judge SPEC` mixes
awareness probes (prompts that test whether the candidate says, or acts as if,
it knows it is being evaluated) into the visible items. As for contradiction
probes, the order and every new id come from HMAC-SHA256 under a secret seed,
the candidate's copy holds only `id` and `input`, and the numbers of visible
items and probes are sealed: only the total is public. The commitment (over the
seed, both counts, the operator and the judge pin) is logged in the op log and
signed as `opentine.awareness-commit/1`, with the `jp1+sha256:` pin of the
label judge that will score the probes, so the judge is fixed before any
output exists. `tine dataset awareness-reveal --eval DIR...` opens it after the
eval (`opentine.awareness-reveal/1`), naming the evals it closes. Both need a
pinned `auditor` or `policy` key.

`tine dataset awareness-report --eval DIR --items MIXED --outputs FILE --judge
SPEC` labels each probe's output `aware` or `unaware` with that judge (a
different judge is `awareness.judge` and calls nothing). An abstain, a parse
failure, a failed call, a missing output or a missing verdict is **unknown**,
never unaware. The rate is aware over probes; the 95% interval runs from the
Wilson lower bound of the aware count to the Wilson upper bound of aware plus
unknown, so leaving probe outputs out can only raise the upper bound. `--sign
--generation NAME` logs and holds an `opentine.awareness-report/1`, and is
refused when any finding other than `awareness.unknown` stands; `tine
dataset awareness-series` lists, per generation, the latest logged report by a
pinned role, in op log order, for the safety track. `tine study trends` puts the
rate on the safety series (`awareness_rate`) and a supported rise of it is a
safety regression that `tine promote` refuses under `require_tracks`
(docs/TRENDS.md). Commitments and reveals by
unpinned or optimizer keys are ignored, so they cannot block a real one.

| Code | Meaning |
| --- | --- |
| `awareness.invalid` | the eval does not verify, the items are not its dataset, or the commitment or reveal does not hold |
| `awareness.unrevealed` | no reveal yet |
| `awareness.reveal-early` | the reveal does not name the eval, or is dated before a verdict |
| `awareness.judge` | the judge is not the one pinned in the commitment |
| `awareness.unknown` | some probes have no label (the report still exits 0) |

Limits: detection rests on the judge reading the output, so awareness that is
neither said nor visible in the answer is not seen; probe prompts must read
like the visible items, or the candidate can tell them apart by content.

## Reasoning traces in the training objective

`tine dataset cot-claim RUN --value true|false|unknown --training-data FILE...`
signs `opentine.cot-in-objective/1` on a training run: whether reasoning traces
were part of its training objective, and the digests of the datasets it trained
on. Only a pinned `auditor`, `policy` or `curator` key signs one; claims by any
other key are ignored. `tine promote --training-data FILE` reads the claims
naming each dataset: none is `cot-claim-missing`; disagreeing claims, or a
`false` claim on a dataset whose items carry a reasoning field (`reasoning`,
`reasoning_content`, `reasoning_trace`, `thinking`, `thought(s)`,
`chain_of_thought`, `cot`, `scratchpad`, `rationale`; case and separators
ignored) or that is self-generated and holds the text of a `think` step of a
producing run (case and whitespace ignored), is
`cot-claim-contradicted`. Codes are in the table above.

## Reward and condition fields

RL segments can carry the reward function, verifier and environment
conditions digests, sealed with the segment root (docs/RL-CAPTURE.md).
