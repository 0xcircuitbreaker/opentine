# Eval statistics and signed promotion

`tine eval compare --ci` says whether one eval beats another, with a stated
test and a reproducible number. `tine promote TARGET --baseline LABEL` moves a
label to a candidate run only when signed eval verdicts beat the baseline under
that test. Both emit only existing kinds: `attestation` objects and the
admission VSA. The two claim conventions below are documentation, not new
object kinds, wire formats or vector families. No verifier reads them to reach
a verdict: `tine verify`, the pyz and the TS verifier check the envelope
signature and report the claim `unchecked` (FREEZE.md, ruling (b)). The
checks live in `tine eval compare` and `tine promote`.

## An eval result is bound to its run

`tine eval run` and `tine eval ci` check every output against the run it names before
they score or sign anything. When the repository (`--repo`, default `.`) holds the
run, the output must be something the run recorded:

- `exact`: it equals a value a step returned, or one nested in it, JSON held in a
  string included;
- `contained`: its text stands as a whole word, phrase or number in one of those
  values, such as an answer cut out of a longer reply;
- `tool_input`: no step returned it, but a tool call was given it, such as an answer
  submitted through a tool.

Anything else is refused with `eval.run-mismatch`, exit 1, and nothing is written.
A prompt is not an output. To score something computed from a run and not recorded in
it, name it something other than the run. A shortened run id or ref (`main` for
`heads/main`) is refused too. A run the repository does not hold is `unchecked`, and
the output says so with `advisory:eval.run-unchecked`.

What the check does not show:

- `contained` is about text, not meaning. `yes` is in many runs, and a run that said
  "not Paris, it is Lyon" contains `Paris`. A number must match whole: `3` is not in
  `3.14`, and `5` is not in `-5`.
- A run that answers several items does not record which answer is for which item, so
  answers swapped within one run pass.
- Credentials are redacted before a run is stored. An output that matches only after
  redaction is `contained`: another secret of the same kind would match as well.

The eval id covers the dataset, the scorer, the time and the signer. The **result
id** adds the outputs:

```
result = "sha256:" + sha256("opentine.eval-result.v1:" + JCS({eval, dataset,
         verdicts_sha256, outputs: [{item, run, output: "sha256:<JCS of the output>"}]}))
```

`result.json` in the eval folder is an attestation by the eval key with claim
`opentine.eval-result/1`: these fields, the digest of `coverage.json`, and per run how
many outputs were `exact`, `contained`, `tool_input` and `unchecked`. `tine eval
verify` recomputes it from the verdicts and fails with `eval.summary-mismatch` when it
is missing, edited, signed by another key or taken from another eval, or when
`coverage.json` is not the one it names. The folder does not hold the outputs, so
verify cannot check their digests: two evals with equal verdicts of one run differ only
in their result ids. A folder with no trace of a result, as older versions wrote,
still verifies, with `advisory:eval.result-missing`.

Each scored run that the repository holds also gets an attestation with claim
`opentine.eval-run-result/1`: the result id, that run's items, passes and mean score,
and `experimental` (below). The result is then found from the run:

```bash
tine query "SELECT result, passed, items, mean_score FROM eval_results
            WHERE target = 'run:sha256:...'" --verify
```

When the attestation cannot be written, as in a read-only checkout, the eval still
succeeds with `advisory:eval.result-not-stored`.

## `tine eval compare A B`: is the difference real?

Every comparison, with or without `--ci`, ends with `significance`: `n`, and per
metric the change (B minus A), its interval, a p-value, the test used and whether the
change may be called significant.

| Metric | Test | Interval |
|--------|------|----------|
| `pass_rate` | `mcnemar-exact`: exact two-sided binomial test of the items that flipped | `newcombe`: Newcombe's score interval for paired proportions (1998, method 10) |
| `score` | `permutation` (sign flips, as `--ci permutation`) | `paired-bootstrap` (as `--ci paired-bootstrap`) |
| `score`, more than 1000 items | `paired-z` (`permutation` when fewer than 30 changed) | `normal` |
| `score`, more than 1000 items, all 0 or 1 | `mcnemar-exact` | `newcombe` |

n counts items, not verdicts: epochs of one item are averaged, and under a cluster
key each cluster is one unit. Both metrics then use the `score` row's tests.

A change is significant only when n is at least 10, p is below `--alpha` and the
interval excludes 0. Otherwise `reason` says why not: `sample-too-small`,
`not-comparable` (a shared item differs, or the scorer, its version or the threshold
does), `items-differ` (an item or an epoch was scored on one side only, as after
`--continue-on-error`; `unpaired` counts them), `coverage-missing` (without
`coverage.json` an epoch or a cluster member looks like an item), `clusters-differ`
(the two evals cluster an item differently), `no-shared-items`, `eval-not-verified`, `interval-unresolved` (too few
`--resamples` for `--alpha`) or `not-significant`. The two metrics are tested
separately, each at `--alpha`.

Below 10 items no `--ci` result can be attested, and the text output makes no call.
`stats` itself follows its published convention and keeps its own `significant`:
read `significance` for the call.

## `tine eval compare A B --ci paired-bootstrap|permutation`

```
tine eval compare A B --ci paired-bootstrap [--alpha 0.05] [--seed 0] [--resamples 2000]
                      [--export FILE] [--attest KEY --output FILE] [--signed-at TIME] [--json]
```

Both eval folders are verified first. The items both evals scored are paired.
Two metrics are compared: `score` (the mean verdict score) and `pass_rate` (the
share of items that passed). For each metric the report gives:

- `a` and `b`, the two means;
- `delta`, which is `b - a`;
- `ci`, the bootstrap interval of the delta, or `p_value` for a permutation test;
- `significant`, `regression` and `improvement`.

`regressions` lists the metrics that regressed. `--exit-code` exits 1 on any
regression.

| Test | Resample | Significant when |
|------|----------|------------------|
| `paired-bootstrap` | n paired differences with replacement, `R` times | the interval `[floor(alpha/2 R), ceil((1-alpha/2) R) - 1]` of the sorted sums excludes 0 |
| `permutation` | flip the sign of every difference, `R` times | `p = (k + 1) / (R + 1) < alpha`, where k counts sums at least as far from 0 as the observed one |

The arithmetic is exact. Scores have at most six decimal places, so they are
counted in integer micro-units. The only randomness is Python's
`random.Random` seeded with the string
`"opentine.eval-compare/1:<seed>:<metric>"`. Decimals are printed with six
places, rounded half-even. The same evals with the same seed always give the
same numbers.

`--export FILE` writes the input the numbers come from:

```json
{"convention": "opentine.eval-compare/1", "method": "paired-bootstrap", "alpha": "0.05",
 "seed": 0, "resamples": 2000, "a_eval": "sha256:…", "b_eval": "sha256:…",
 "items": [{"item": "q1", "a": "0.5", "b": "1", "a_passed": false, "b_passed": true}]}
```

`python scripts/eval_compare_reproduce.py FILE` is a standalone script that
uses only the standard library and imports nothing from opentine. It prints the
same `stats` object, byte for byte.

### Claim convention `opentine.eval-compare/1`

`--attest KEY --output FILE` writes an `attestation` on eval B's id, signed with
Ed25519. Its claim is:

```json
{"schema": "opentine.eval-compare/1", "a": "sha256:<eval A>", "b": "sha256:<eval B>",
 "export_sha256": "<sha256 of the JCS export>", "stats": { … }}
```

## `tine promote TARGET --baseline LABEL`

```
tine promote RUN --baseline LABEL --approve --key-file KEY --output APPROVAL.json [--state DIR]
tine promote promote.toml --sign-policy --key-file POLICY_KEY --output POLICY.json
tine promote RUN --baseline LABEL --key-file KEY --policy promote.toml --output DIR \
    --baseline-evals DIR --evals DIR --holdout BASE_DIR CAND_DIR \
    --approval APPROVAL.json --spent USD [--policy-attestation POLICY.json]
    [--loop LOOP] [--state DIR] [--at TIME]
tine promote RUN --baseline LABEL --revert --reason TEXT --key-file KEY --policy promote.toml --output DIR
tine promote RUN --baseline LABEL --canary DIR --baseline-evals DIR --key-file KEY --policy promote.toml --output DIR
```

Without `--baseline`, `tine promote TARGET --name NAME` is still the
compare-and-swap `promotions/<name>` ref update.

The promotion policy is a `[promote]` TOML table. It is local configuration,
like `.tine/evals.toml`:

```toml
[promote]
label_policy = "labels.json"   # an opentine.admission-policy covering labels/<LABEL>
test = "paired-bootstrap"      # or "permutation"
alpha = "0.05"
seed = 0
resamples = 2000
min_n = 30                     # paired items, on the main set and the holdout
metric = "pass_rate"           # or "score"
budget_usd = "10"              # the spend cap; --spent is checked against it
approvers = ["sha256:<key fingerprint>"]
min_approvals = 1
require_holdout = true
eval_signers = ["sha256:<key fingerprint>"]   # the keys trusted to sign verdicts
require_result = false         # true: refuse an eval of a held run with no result.json
scorer_isolation = "advisory"  # 0.85: or "required"; profile = "rsi" implies "required"
holdout_queries = "advisory"   # 0.86: or "required"; profile = "rsi" implies "required"
regions = "advisory"           # 0.87: or "required"; profile = "rsi" implies "required"
skill_labels = "advisory"      # 0.88: or "required"; profile = "rsi" implies "required"
judge_assurance = "advisory"   # 0.89: or "required"; profile = "rsi" implies "required"
agreement_floor = "0.6"        # 0.89: both lower bounds (kappa vs consensus, multi-rater alpha)
agreement_min_items = 20       # 0.89: items the judge is compared on
agreement_min_coverage = "0.9" # 0.89: share of consensus items the judge decided
monitor_coverage = "advisory"  # 0.90: or "required"; profile = "rsi" implies "required"
required_monitors = ["rules"]  # 0.90: monitor ids, added to the trust bundle's required
```

### What the gate checks

A label moves only when every check passes. Each refusal names its reason:

| Code | Refused when |
|------|--------------|
| `promote.eval-invalid` | an eval folder does not verify |
| `promote.untrusted-eval` | a verdict is signed by a key not in `eval_signers` |
| `promote.evals-not-candidate` | the candidate's verdicts do not all score the candidate run |
| `promote.evals-not-baseline` | the baseline's verdicts do not all score the label's current holder; on a first promotion (no holder), they do not all score one run other than the candidate |
| `promote.dataset-mismatch` | the two sides scored different datasets |
| `promote.scorer-mismatch` | the two sides (or the holdout or canary pair) used another scorer, `scorer_version` or `threshold`, or one side mixes several |
| `promote.n-below-minimum` | there are fewer than `min_n` paired items |
| `promote.ci-crosses-zero` | the bootstrap interval of the delta does not lie above 0 |
| `promote.not-significant` | the permutation test shows no significant gain at `alpha` |
| `promote.missing-holdout` | the policy requires a holdout and none was given |
| `promote.holdout-not-held-out` | the holdout is the main dataset |
| `promote.missing-approver` | there are fewer valid approvals than `min_approvals` from keys in `approvers`, for this run and this label; an approval signed by the promoting key or by an `eval_signers` key never counts, so a loop cannot approve itself |
| `promote.approval-stale` | an approval for this run and label names another holder (`previous`) or label `sequence` than the label state now has: every move appends to the history, so an approval counts for one move and a revert retires it |
| `promote.policy-unsigned` | the key roles name a `policy` role only in the unsigned `.tine/key-roles.toml` (`roles: unpinned`, 0.59: no policy key counts), or the pinned roles name one and no `--policy-attestation` is an `opentine.promotion-policy/1` attestation, signed by a `policy` key that is neither the promoting key nor an `optimizer` key, over this policy file and its label admission policy (both sha256) |
| `promote.over-budget` | `--spent` is above `budget_usd` (`--spent` is required and must be a non-negative decimal) |
| `promote.item-mismatch` | the two sides of a pair scored different item sets: n is always the full paired set, so a candidate cannot drop the items it fails |
| `promote.key-separation` | the repository's key-role policy (`.tine/key-roles.toml`, see `tine key lint`) lists the promoting key in a scorer, dataset, verdict or approver role; with no policy file nothing is refused |
| `promote.loop-stopped` | `--loop LOOP`, or the candidate run's metadata (`opentine.loop`, or `opentine.task` naming a loop generation), names a stopped loop (`tine loop stop`: its coord record or the hold that keeps the stop); `--revert` stays allowed |
| `promote.label-policy` | the admission policy does not cover `labels/LABEL`, or its `subjects` do not list the promoting key |
| `promote.scorer-in-process` | (0.85) an eval ran a `python:` or `plugin:` scorer without `--isolate` while the policy sets `scorer_isolation = "required"` or `profile = "rsi"`; otherwise the same finding is the advisory `advisory:scorer.in-process` in the output's `advisories` (docs/SCORER-ISOLATION.md) |
| `promote.plan-missing`, `promote.plan-invalid`, `promote.plan-signer`, `promote.plan-mismatch`, `promote.plan-after-outputs`, `promote.seed-not-committed`, `promote.coverage`, `promote.candidates-over-plan`, `promote.uncorrected`, `promote.eval-signer-role`, `promote.selection-rejected`, `promote.selection-missing`, `promote.selection-selector-mismatch` | (0.86) a pre-registered plan (`--plan`, `--reveal`) is required and missing, does not hold, or its corrected test fails; under `profile = "rsi"` a verdict signer holds no pinned `scorer` role. Without a plan and without `require_plan` the advisory is `advisory:promote.no-plan` (docs/EVAL-PLANS.md) |
| `promote.track-regression`, `promote.track-registry`, `promote.track-unrecorded`, `promote.track-incomparable` | (0.93) drift tracks (docs/TRENDS.md#drift-tracks): a supported drop beyond a track's `max_regression` against the parent or the pinned baseline, an unusable track registry, no lineage record for the candidate, or a point that cannot be compared. Refusals with `require_tracks` (on under `profile = "rsi"`), `advisory:`-prefixed otherwise |
| `promote.eval-overlaps-issue` | (0.94) the candidate cites an issue (`lineage record --addresses`) and an eval it was scored on derives from, or holds the text of, the issue's evidence runs, or that cannot be shown (docs/ISSUES.md). A refusal under `profile = "rsi"` or the pinned `data.issue_disjoint` rule, `advisory:`-prefixed otherwise |
| `promote.continue-decision` | (0.96) the candidate's signed lineage variant is generation N+1 and no verifying safety case for generation N has a k-of-n continue decision from pinned approver keys (docs/SAFETY-CASES.md). A refusal under `profile = "rsi"`, `advisory:`-prefixed otherwise and only once a case of that lineage exists |
| `promote.holdout-query-budget` | (0.86) a lineage node made more queries against a sealed holdout than its commitment's `max_queries`, while the policy sets `holdout_queries = "required"` or `profile = "rsi"`; otherwise the advisory `advisory:holdout.query-budget` (docs/HOLDOUTS.md) |
| `promote.region-modified`, `promote.regions-unpinned` | (0.87) the policy sets `regions = "required"` (or `profile = "rsi"`) and the working tree changes code outside an EVOLVE-BLOCK region, adds or removes a covered file or tampers with a marker, or no signed region pin is filed; otherwise findings are the advisory `advisory:regions.outside-modified` (docs/INTEGRITY.md) |
| `promote.judge-unvalidated`, `promote.judge-agreement`, `promote.judge-not-independent` | (0.89) one gate for every `llm-judge` pin of an eval folder the gate reads, while the policy sets `judge_assurance = "required"` (or `profile = "rsi"`): *unvalidated* when there is no held `opentine.judge-validation/1` record signed by a pinned non-`optimizer` `scorer` or `policy` key, `judge.json` is missing or not what the verdicts pin, or a verdict has no `jp1+sha256:` pin; *agreement* when the agreement recomputed from `REPO/.tine/labels/*` (signed judge outcomes, labels before the reveal, judge-vs-consensus kappa and multi-rater alpha lower bounds at `agreement_floor`, `agreement_min_coverage`, `agreement_min_items`) fails, no queue revealed the judge, or a queue does not verify; *not-independent* when the judge belongs to the candidate's lineage family or no signed lineage record names the candidate. `agreement_floor`, `agreement_min_coverage` are plain decimals in [0, 1] with at most six places. Otherwise the advisories `advisory:judge.unvalidated`, `advisory:promote.judge-agreement` and `advisory:lineage.judge-not-independent` (docs/JUDGES.md) |
| `promote.skill-label-required`, `promote.skill-unrecorded` | (0.88) the candidate's signed lineage record names another `skill` tree than the holder's and the label is not a skill label (`skill.*`), or a skill label moves to a candidate whose record names no skill, while the policy sets `skill_labels = "required"` (or `profile = "rsi"`); otherwise a skill change under another label is the advisory `advisory:promote.skill-changed`. The change is shown as `skills` (`from`, `to`, `label`) in the output and the signed decision, and `--revert` moves a skill label back like any other (docs/LINEAGE.md). Under the rule a lineage record counts only when signed by a pinned non-`optimizer` key role; an optimizer-signed or unpinned record makes the skill unknown and is refused |
| `promote.monitor-coverage` | (0.90) a required monitor did not watch the candidate. The candidate's events are the captured ingest events whose `run` names it (`run:sha256:HEX`, `sha256:HEX` or `HEX`, after NFKC normalization and case folding) in every held stream; its window runs from the first to the last batch holding one, both ends included. For each required monitor every such event must be evaluated (not errored) in a ledger with no unsigned, broken or forged record, signed by a key the trust bundle binds to that monitor; all of them under one config whose digest and threshold have a validated operating point; and the monitor must have a heartbeat of that config at or before the window's start and no stale stretch touching the window (checked at the window's end, never the wall clock). No event naming the candidate is a refusal too. Required monitors are the trust bundle's `monitors.required` (a pinned rule: refused in every mode, and `[promote]` cannot mark one not required; under a pinned owner a missing or unverifiable bundle refuses too) plus `required_monitors`; with `monitor_coverage = "required"` (or `profile = "rsi"`) a gap of the latter refuses, otherwise it is `advisory:promote.monitor-coverage`. With no required monitor nothing changes (docs/MONITORS.md) |
| `promote.eval-unbound` | the repository holds the candidate, and the `result.json` of an eval of it says its outputs were not checked against the run. Score it again with `tine eval run --repo`. An eval with no `result.json` (written by 0.99.18 or older, by `opentine.loops.run_eval`, or stripped) is `advisory:eval.unbound`; `require_result = true` in the policy refuses it. A baseline only ever gets the advisory |
| `promote.experimental-run` | the candidate is an experiment ([below](#experiments-are-not-promoted)). `tine promote --name` refuses it too |
| `promote.already-current` | the run already holds the label |
| `promote.not-current` | the run to revert does not hold the label |

The holdout must beat the baseline under the same test as the main set.
Advisory findings never block by default (owner decision D12). Only these
facts do: hashes, signatures and the policy.

### Experiments are not promoted

A run is an experiment when:

- its metadata sets `opentine.experimental` or `opentine.counterfactual`, or an earlier
  version of its metadata did;
- it holds a step that a fork edited (`tine repo fork --set`, `--unset`,
  `--edit-file`); or
- a ref under `experiments/*` names it, or the reflog says one did. A run that
  `heads/*` or `runs/*` held first stays normal when an experiment starts from it.

A run made from an experiment by a fork, a merge or a cherry-pick is one as well: it
keeps the steps under a new id. A step that a normal run holds too is that run's. A
cherry-pick made by an older OpenTine does not name its source, so it is not followed.

The first two are refused for good. Record the task again as a normal run and
evaluate that. A run that only lived under `experiments/*`, or was made from one that
did, can also be cleared:

```bash
tine repo branch kept experiments/try      # keep it as a normal run
tine eval run DATASET.jsonl --run RUN ...  # evaluate it there
tine promote RUN --name production
```

What clears it is a verified `opentine.eval-run-result/1` on the run that says
`experimental: false`; an eval made while it was an experiment says `true` and does
not count. The signed gate accepts only results signed by the policy's
`eval_signers`, and a floor with `signed_evals` only those by its own; with neither,
any key's result counts. The scores do not matter here: a failing eval clears the run
too. What a run must score is set by the signed gate, or by `min_scores` in the floor.

`--revert` stays allowed. A clone, a bundle and an archive copy an existing promotion
as it is, unless the repository has a floor. The reflog is local history that can
expire, so the `experiments/*` rule guards against mistakes, not against someone who
can rewrite `.tine`. No copy of a repository carries the reflog: a bundle, clone or
push of `heads/kept` alone, or an archive made after the `experiments/*` ref was
deleted, holds a run that looks normal. Copy the `experiments/*` ref with it (`--all`),
or mark the run with `opentine.experimental`, which travels. A run the repository does
not hold is not judged.

### Signing the policy

The promotion policy and the label admission policy are files a
self-improving loop may be able to edit. When the key roles name a `policy`
role, only a signed policy counts. A holder of a `policy` key signs
the exact files:

```
tine promote promote.toml --sign-policy --key-file POLICY_KEY --output policy.json
tine promote RUN --baseline prod ... --policy promote.toml --policy-attestation policy.json
```

The attestation covers the sha256 of `promote.toml` and of the label policy
it names, so any edit (a raised `budget_usd`, a new approver, a wider
`labels/*`) needs a new signature. The promoting key and `optimizer` keys
never count, and `tine key lint` refuses an optimizer key that also holds a
`policy` key. The decision records the attestation (`policy_attestation`) and
the VSA lists it as `policy:<signer>` in `inputAttestations`.

### Pinning the key roles (0.59)

`.tine/key-roles.toml` is a file in the repository, so a loop that can write
it could name its own key a `policy`, `scorer` or `stopper` key. Roles grant
those powers only when an owner-signed trust bundle (SPEC 8.26) carries them
and the owner key is pinned outside the repository:

```
tine trust bundle create --key-file OWNER_KEY --name example.com/trust --serial 1 \
  --pin SIGNER_FP --key-roles .tine/key-roles.toml --output .tine/trust-bundle.note
export OPENTINE_TRUST_OWNER='example.com/trust+...'   # or $XDG_CONFIG_HOME/opentine/trust-owner
```

The bundle is read from `$OPENTINE_TRUST_BUNDLE` or `.tine/trust-bundle.note`;
a lower serial than the highest one seen is refused (rollback, as in 0.51)
and a pinned owner with a bad bundle refuses outright. With only the unsigned
file the roles are `unpinned` (`tine key lint` prints `roles: unpinned`,
`--json` `pinning`): they still refuse (key separation), but a `policy` role
refuses every policy with `promote.policy-unsigned`, a `scorer` role pins no
lineage signer (`signers: unpinned`), a `stopper` role verifies no stop, and
no policy key can pin the integrity protected list.

A run with an integrity taint (docs/INTEGRITY.md) is refused with
`promote.score-tainted` whether the taint is filed or held: from 0.59 the taint
is also a `tine repo hold` that `tine repo hold release` refuses, so deleting the file
does not launder the score.

`--sealed-holdout DIR` (0.60, repeatable) names a sealed holdout whose
exposure budget must hold: a holdout revealed past its budget, or whose
access records do not chain, is refused with `promote.holdout-exposed`
(docs/HOLDOUTS.md). Holdouts kept under `REPO/.tine/holdouts/` are checked
whether or not they are named. `--canary-lengths FILE` (0.60) runs `tine dataset
canary-check` on a scoring run's code lengths and refuses with
`promote.canary-failed` when it does not pass, and with
`promote.canary-run-mismatch` when the signed lengths name a run other than
the candidate.

### A repository promotion floor (0.99.11)

Opt-in: a repository with no `.tine/promotion.toml` has no floor and behaves
as before. With one, every promotion meets it, whatever `--policy` file or
flags the promoter passes:

```toml
[require]
admission = ["promote"]          # policies that must have admitted the run
min_n = 30                       # paired items, at least (--baseline)
min_approvals = 1                # listed approvals, at least (--baseline)
signed_evals = true              # an evaluation signed by a listed key
eval_signers = ["sha256:<fingerprint>"]
min_scores = { acc = 0.9 }       # optional: scores a signed evaluation must reach
```

- The signed gate (`--baseline`) uses the larger of the policy file's and the
  floor's `min_n` and `min_approvals`; `--require-admission` adds to
  `admission`, never replaces it; under `signed_evals` a policy whose
  `eval_signers` name a key the floor does not list is refused
  `promote.untrusted-eval`.
- A `promotions/<name>` move (`tine promote --name`, `Repo.promote`, MCP
  `promote_run`) needs an admission by each `admission` policy
  (`promote.not-admitted`) and, under `signed_evals`, an `evaluation`
  attestation on the run whose Ed25519 signature verifies under a listed key
  (`promote.untrusted-eval`; an unsigned self-score never counts). A ref move
  carries no paired evals or approvals, so a floor that sets `min_n` or
  `min_approvals` refuses it (`promote.n-below-minimum`,
  `promote.missing-approver`): promote through `--baseline`.
- The same check runs on every `promotions/*` move through the library:
  `Repo.update_ref` and `Repo.update_refs` (`promotions/x` or
  `refs/promotions/x`) refuse a run below the floor with the same codes.
- Under `signed_evals` any evaluation signed by a listed key counts, whatever
  its scores, unless `min_scores` names metrics it must report at or above
  the given values; an evaluation below them does not count.
- The signed gate takes the floor of `--repo`. When a floor file sits in a
  `.tine` it does not load (in `--repo`'s folder when the repository will not
  open, or in the `.tine` that holds `--state`), it refuses rather than run
  without the floor.
- `0`, `false`, negative or non-integer counts, `signed_evals = false`,
  `signed_evals` without `eval_signers`, an unknown key or a file that is not
  TOML refuse every promotion: the floor never fails open. Neither does a
  dangling symlink at `.tine/promotion.toml`.
- `--json` carries `evidence`: the floor's `policy_sha256` (`null` without a
  floor), the `admission` policies checked, and the signed evaluation ids
  (`--name`) or the effective `min_n`, `min_approvals` and input URIs
  (`--baseline`).

Keep the file under review like `key-roles.toml`: whoever can rewrite it can
lower the floor. `.tine/promotion.toml` is a control file of the integrity
check (like `protected.toml` and `key-roles.toml`), so a run whose tool calls
write or delete it is reported `protected-list` without listing it by hand.

### Approvals are bound to one move

`--approve` reads the label state (`--state`, default `.tine/promotion/`) and
signs the holder the candidate would replace (`previous`) and the state's
`sequence` (the length of its history). The gate counts an approval only when
both still match, so an approval cannot be replayed after a revert or reused
for a second move.

### What a promotion writes

- `vsa.json` is the existing admission VSA: a DSSE envelope with predicate
  `verification_summary/v1`. Its fields are:
  - the subject: the candidate run;
  - `resourceUri`: `tine://promotion/labels/LABEL`;
  - the admission policy's URI and digest;
  - `verifiedLevels`: the policy's levels;
  - `inputAttestations`: every eval folder (`eval:<id>`, the sha256 of its
    `verdicts.jsonl`), every approval and every comparison. This is the
    frozen-safe lineage: VSA evidence plus verdict references.
- `decision.json` is an attestation on the candidate run (claim
  `opentine.promotion-decision/1`).
- `compare.json` and `holdout-compare.json` are the signed comparisons.

`--revert` writes only a `decision.json` with `action: "revert"` and the
`reason`. The label goes back to the run it held before. A canary
(`--canary DIR`) compares a trusted, signed canary eval against the baseline.
The baseline eval is checked like the gate's: signed by an `eval_signers` key
and scoring the run the candidate replaced (or, when it replaced none, one
run other than the candidate).
The canary pair must also pass the gate's like-with-like checks: the same
items, dataset and scorer config, and at least `min_n` paired items; a canary
that fails them is refused (exit 1) and neither passes nor reverts.
On a significant regression in the policy's metric, it reverts automatically
and signs a decision with `reason: "canary-regression"` that carries the
statistics.

The label state is `STATE/LABEL.json` (default `.tine/promotion/`). It holds
the current holder and the history, each step with the sha256 of its decision.
It is local state, like the merge queue's, not a wire format.

### Claim conventions

```json
{"schema": "opentine.promotion-approval/1", "candidate": "run:sha256:…", "label": "prod",
 "previous": "run:sha256:…" | null, "sequence": 2}
{"schema": "opentine.promotion-policy/1", "policy_sha256": HEX, "label_policy_sha256": HEX}
{"schema": "opentine.promotion-decision/1", "action": "promote" | "revert",
 "label": "prod", "candidate": "run:sha256:…", "previous": "run:sha256:…" | null,
 "vsa_sha256": "…", "inputs": [ … ], "stats": {"main": { … }, "holdout": { … }},
 "spent_usd": "…", "budget_usd": "…", "policy_sha256": HEX,
 "label_policy_sha256": HEX, "policy_attestation": {"signer", "sha256"} | null,
 "sequence": 2}
```

A policy attestation's `target_id` is `sha256:` + the policy's sha256.

A revert decision carries `reason` and `stats`, and no `vsa_sha256` or
`inputs`.

### Limits

- `--spent` is a declared value: the gate checks it against the cap but does
  not measure spend.
- Label state is local state. Approval binding and the history are as
  trustworthy as the directory that holds them.
- A loop is stopped in one repository; there is no remote loop stop.
- The loop stop's hold lives in `.tine/holds`: `tine repo hold release` refuses it,
  but a process that can write that file directly can remove it, as it can
  any local file.

### Offline verification

Every object is an existing kind, so a promote, revert, promote sequence
verifies offline in the Python reference, `tine-verify.pyz` and the TS
verifier:

- the VSA through `vsa.verify`;
- each decision, approval and comparison through `sig.verify` in the
  attestation family.

The shared fixture is `tests/data/promotion_chain.json`. The tests that read
it are `tests/test_promotion_offline.py` and
`ts/verifier/test/promotion.test.ts`.
