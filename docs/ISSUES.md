# Issues, feedback and disjoint evals (0.94)

A loop's input signals are records. An issue names the runs that show a
problem, feedback rates runs with the submitter's identity class, and a variant
that claims to fix an issue cites it, so `tine promote` can check that the fix
was scored on items the issue's evidence did not supply. Every record is an
existing `attestation` whose claim names its convention: no object kind and no
`tine verify` code is added. Each record is held under a `dataset-record:` row
that `tine repo hold release` refuses, and readers scan the object store, so
dropping a hold row hides nothing.

## Issue records: `opentine.issue/1`

```json
{"convention": "opentine.issue/1", "issue": "iss-HEX16", "title": "...",
 "evidence": ["run:sha256:..."],
 "recipe": null | {"corpus_digest", "backend", "k", "seed", "cluster"},
 "recipe_digest": null | "sha256:...",
 "labeller": null | {"model", "digest", "plugin"},
 "fingerprints": ["t:HEX32"], "source": "runs" | "cluster" | "feedback" | "sweep",
 "recorder": "sha256:...", "at": "..."}
```

* The issue id is `iss-` and 16 hex digits of SHA-256 over
  `opentine.issue.v1:` and the canonical JSON of the sorted evidence and the
  recipe digest. The same evidence under the same recipe is the same issue,
  and recording it twice is refused.
* The recipe digest covers the `tine transcripts cluster` parameters: the corpus
  digest, the embedding backend (and its weights digest), `k`, the seed and the
  cluster id. The same corpus, backend, `k` and seed give the same clusters, so
  anyone can re-derive the evidence of a cluster issue.
* `labeller` is the provenance of the model that named the issue. Nothing is
  labelled built in. A plugin (`tine issue sweep --labeller MODULE:ATTR`) or the
  recorder (`--labeller-model`, `--labeller-digest`) supplies it.
* `fingerprints` are the text fingerprints (docs/DATA-LINEAGE.md) of the
  evidence runs' prompts and final answers.
* An optimizer key may not record an issue, and an unreadable key-role policy
  counts as one. A reader marks a record `verified` only when its signature
  verifies, the payload signer is the key that signed (`used_key_fingerprint`),
  and that key holds a pinned `reviewer` or `approver` role and is not a
  pinned optimizer key. A record by any other key (including a fresh key a
  loop made for itself) is listed as `recorded` and cannot be cited.

`tine issue record --title T` takes its evidence from one of these:

* `--run RUN...`;
* `--cluster ID --k N --seed S [--backend M]`, which takes the cluster's members
  and records the recipe;
* `--from-feedback [--max-rating N]`, which takes every run with *counted*
  feedback rated at most N. Agent-class feedback never counts.

`tine issue list` prints every record with its verification.

### Scheduled clustering: `tine issue sweep`

`tine issue sweep --every SECONDS [--now TIME] [--min-size N] [--k N] [--seed S]
[--labeller MODULE:ATTR] --key-file KEY` clusters the repository's runs with the
seeded recipe. It records one `source = "sweep"` issue for each cluster of at
least N runs that holds a run no earlier sweep saw. A scheduler, a CI job or an
ingest hook can run it. The state file `REPO/.tine/issues/sweep.json`
(`opentine.issue-sweep-state/1`) keeps the last sweep's instant and the runs it
saw. A sweep before `--every` seconds have passed does nothing (`due: false`).

The clock is injected. `--now` is the instant of the sweep, and the default is
the current time, so a schedule is tested by counting sweeps at given instants.
A `--now` before the last sweep is refused, because the clock moved back. A
state file that does not parse is refused and never reset.

A labeller plugin is a callable. It is given `{"cluster", "size", "members",
"exemplar"}` (the exemplar's redacted text) and returns `{"title", "model",
"digest"}`.

## Feedback: `opentine.feedback/1`

```json
{"convention": "opentine.feedback/1", "run": "run:sha256:...", "rating": 1,
 "note": "...", "class": "end-user" | "operator" | "agent", "submitter": "...",
 "intake": null | {"grant", "agent", "tenant", "intake_sha256", "received_at"},
 "signer": "sha256:...", "at": "..."}
```

Every reader recomputes the identity class and never takes it from the claim:

| Class | When |
| --- | --- |
| `operator` | the signer holds a pinned `reviewer` or `approver` role in the owner-pinned trust bundle and is not an optimizer key |
| `end-user` | `intake` names a serve `feedback` token (`grant` is its id, and the submitter is `grant:ID`), and the record was imported by an operator key |
| `agent` | anything else, the optimizer's own keys included |

Agent-class feedback is listed but never counts. Promotion-facing readers,
such as `issue record --from-feedback`, read only counted feedback. A submitter
(the signing key, or the token for end-user rows) counts once per run. A second
rating, a replay or a duplicate is refused on write, and only the earliest
(by `at`, then record id) counts on read.

* `tine feedback add RUN --rating 1..5 [--note T] --key-file KEY` signs a rating with
  the key's own class.
* `tine feedback list [--run RUN]` prints each record's recomputed class and
  `counts`, and a per-run summary with the mean of the counted ratings.

### End users through `tine serve`

`tine serve token mint --role feedback [--agent ID]` mints a token that can
make one call and no other: it reads nothing, uploads nothing and moves no ref.

```
POST /v1/tenants/T/feedback  {"run": "run:sha256:...", "rating": 1..5, "note": "..."}
```

The response codes are:

* `404` when the tenant does not hold the run;
* `409 {"code": "feedback.duplicate"}` when the token already rated the run;
* `403 {"code": "feedback.role"}` for any token that is not a feedback token;
* `403 {"code": "feedback.self"}` when the token's agent id authored the run
  (compared as approve tokens compare them), so a loop cannot rate its own runs.

The server signs nothing. It stores the row under
`<objects root>/.feedback/<tenant>/`, with a name derived from the token id and
the run, published with a hard link that fails when the name exists. It also
writes an `update_ref` audit row, so the row is in the transparency log.

`tine feedback import --serve-root ROOT --tenant T --key-file KEY` reads those rows
offline. It checks each row's token against `ROOT/auth.sqlite3`: the token must
be a `feedback` token of that tenant. It then signs each row as end-user
feedback. The importing key must be a pinned operator key. A row whose token is
unknown or not a feedback token is refused and never signed.

## Citing an issue: `opentine.lineage-addresses/1`

`tine lineage record ... --addresses ISSUE` (repeatable) first checks that each
issue has a verified record. It then writes the variant record unchanged and
signs one citation per issue on the mutation run, with the same key:

```json
{"convention": "opentine.lineage-addresses/1", "variant": "sha256:...",
 "issue": "iss-HEX16", "mutation_run": "run:sha256:...", "signer": "sha256:...",
 "at": "..."}
```

## The disjoint-eval check at promotion

When a signed citation says that the candidate run addresses an issue, every
eval that `tine promote` reads must score items disjoint from the issue's
evidence. This covers the main, baseline and holdout sides.

* The eval dataset must not derive from an evidence run. The check follows
  every recorded derivation, and content, through the self-generated closure
  of docs/DATA-LINEAGE.md.
* No item may hold the text of an evidence run. The check compares the item
  fingerprints in derivation records signed by a pinned `curator` key (never
  an optimizer key, nor a key pinned to no role) with the issue's fingerprints and with the evidence runs' own prompts
  and final answers.

`promote.eval-overlaps-issue` is a command-level code. It is reported when
either test fails, and also when disjointness cannot be shown:

* the issue has no verified record;
* an evidence run cannot be read;
* no derivation record carries the eval dataset's item fingerprints.

The code refuses under `profile = "rsi"` or the trust bundle's pinned rule
`"data": {"version": 1, "issue_disjoint": true}`. A pinned owner whose bundle
does not verify also turns the rule on. Otherwise the code is advisory
(`advisory:promote.eval-overlaps-issue`) and never blocks (owner decision D12).

A candidate that cites no issue is not checked. A citation only ever adds this
check, so every signed citation of the candidate counts, whoever signed it.
