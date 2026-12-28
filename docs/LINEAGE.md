# Self-modification lineage

A self-improving agent loop produces variants: a changed code tree, prompt,
config or set of weights, derived from one or more earlier variants by a
mutation run, kept or discarded by a selector, and sometimes promoted to a
label. OpenTine records each variant as a signed node with links to the
evidence for keeping it, so an auditor can ask of any variant: where did it
come from, and which signed evals justified each step?

This page covers the record, the check and the graph commands (0.58). Nothing here adds an object
kind, a predicate, a wire format or a conformance vector: a lineage record is an
existing `attestation` whose claim follows a documented convention, and the
check is a CLI command with its own codes (`tine verify` and the pyz are
unchanged).

## The record

`tine lineage record` signs an attestation on the mutation run with an Ed25519
key (`tine-attest/2`). Its claim:

```json
{
  "convention": "opentine.lineage.variant",
  "variant": "sha256:…",
  "artifacts": {"code_tree": "sha256:…", "prompt": "sha256:…",
                "config": "sha256:…", "weights": "sha256:…"},
  "parents": ["sha256:…"],
  "mutation_run": "run:sha256:…",
  "evals": [{"eval": "sha256:…", "verdicts_sha256": "…"}],
  "selector": "tournament",
  "decision": {"sha256": "…"},
  "policy": "…",
  "loop": "opt"
}
```

| Field | Meaning |
| --- | --- |
| `artifacts` | One or more of `code_tree`, `prompt`, `config`, `weights`, (0.88) `skill` and (0.92) the meta-level slots `selector`, `meta_prompt` and `reward_fn`, each a `sha256:` digest. A loop that swaps its selection procedure, meta prompt or reward function therefore makes a new variant. Weights are named by digest only; OpenTine never stores them. `skill` names a skill tree; `tine lineage diff PATH --tree` prints the digest to record. |
| `variant` | `sha256:` over `opentine.lineage.variant.v1:` + JCS of `artifacts`. Equal artifacts are the same variant. |
| `parents` | Zero (a root), one, or many variant ids (a merge or recombination in an archive with many live variants). |
| `mutation_run` | The run that produced the variant; also the attestation's `target_id`. |
| `evals` | The `tine eval run` evals that justified keeping it, by eval id and the SHA-256 of their `verdicts.jsonl`. |
| `selector` | Free text: what chose this variant (a tournament, best-of-archive, a human). |
| `decision` | The SHA-256 of the `decision.json` that `tine promote` wrote (0.57), or `null`. |
| `policy` | The promotion policy's `policy_sha256` (taken from the decision when not given), or `null`. |
| `loop` | The loop id. Recording refuses when `tine loop stop` has stopped that loop. |

The record goes into a lineage folder, `REPO/.tine/lineage` by default, named
by digest with the evidence it cites:

```
variants/HEX.json     the signed record (HEX is the variant id's hex)
evals/HEX.jsonl       each justifying eval's verdicts, byte for byte
decisions/HEX.json    each cited promotion decision, byte for byte
```

The folder is not trusted for being there: the check re-hashes every file and
re-checks every signature, so a copy of the folder checks the same anywhere.
A record, decision or verdict with a duplicate JSON key is refused rather than
read last-wins, so two readers cannot see two different claims. Signatures are
checked against the key each document embeds: the check proves who signed,
not that the signer is trusted. A loop that holds its own eval key can still
sign its own verdicts; pin the eval and promotion keys (0.57 promotion pins)
and require a decision when that matters.

```
tine lineage record --run run:sha256:… --key-file optimizer.key \
    --code-tree sha256:… --prompt sha256:… \
    --parent sha256:… --eval evals/cand --decision promote/decision.json \
    --selector tournament --loop opt
```

Recording refuses an eval folder that does not verify. A record names its
evidence; it does not certify it, so the check runs again on every read.

## The check

`tine lineage check VARIANT` walks `parents` depth first from VARIANT, checks
every reachable record once, and exits 1 when it finds anything:

| Code | When |
| --- | --- |
| `lineage.variant-unknown` | VARIANT has no record |
| `lineage.record-invalid` | A record is malformed, is not Ed25519-signed by its `signer` (the embedded key's fingerprint), has an id that is not the digest of its artifacts, or targets another run |
| `lineage.parent-missing` | A parent has no record |
| `lineage.cycle` | The ancestry comes back to a variant on the current path |
| `lineage.evidence-missing` | A justifying eval is absent, its verdicts do not hash to `verdicts_sha256`, a verdict is unsigned, does not verify, repeats an item or scores another run than the mutation run (an eval of another variant cannot justify this one), or a variant with parents names no eval |
| `lineage.decision-mismatch` | The cited decision is absent or unsigned, is not an `opentine.promotion-decision/1` promote of the mutation run, was made under another policy than the record names, or cites none of the variant's evals among its `inputs` |
| `lineage.signer-untrusted` | Eval signers are pinned (below) and a justifying verdict is signed by a key that is not an allowed eval signer, or by an optimizer key; or the cited promotion decision is signed by an optimizer key |

Each finding names the variant it is about, so a problem in an ancestor shows
up when checking any of its descendants. `--json` prints `tine-cli-lineage/1`:
`ancestors` in walk order and `findings` sorted by variant, then code.

### Signer trust

A signature proves who signed a verdict, not that the signer may judge the
loop: a loop could sign its own evals and record a variant on them. `check`
and `why` therefore pin eval signers with the 0.57 key separation:

* the `scorer` role of `REPO/.tine/key-roles.toml` names the allowed eval
  signers, and its `optimizer` role the loop's own keys;
* `--promotion-policy TOML` adds the `eval_signers` of a `tine promote`
  policy; with both, a signer must be in both.

Every verdict of every justifying eval must then be signed by an allowed key
that is not an optimizer key (an optimizer key listed as a scorer is still
refused), or the variant gets `lineage.signer-untrusted`. The output says
`"signers": "pinned"`. With neither source the output says
`"signers": "unpinned"` and the text output prints a warning: the check then
proves who signed, and makes no claim that the signer is trusted.

The cited promotion decision is held to the same separation: signed by an
optimizer key, it gets `lineage.signer-untrusted`. When a decision was read, the
output also has `"decisions"`: `"pinned"` when every decision's signer holds the
pinned `policy` or `verdict` role, else `"unpinned"` with a warning. Give the
promoter's key one of those roles to have it recognised.

### Size limit

Every lineage command except `record` lists and sizes the folder before reading
it and refuses (exit 1, `lineage.too-large`) one over 200000 files or 1 GiB
(`--max-files N`, `--max-bytes N`), without reading a file.

## Links to promotion and loops

* **Promotion decisions.** A decision from `tine promote` (0.57) lists the eval
  folders, approvals, signed comparisons and the signed policy attestation it
  relied on as `inputs`. A variant citing it must share at least one eval with
  those inputs, and its mutation run must be the promoted candidate.
* **Policies.** `policy` is the `policy_sha256` that the decision records. The
  signed policy attestation (`opentine.promotion-policy/1`) is reached through
  the decision.
* **Loop stops.** A record names its loop, and `tine lineage record --loop`
  refuses to add a variant to a loop that `tine loop stop` has stopped.

## Python and TypeScript

`opentine._lineage_check.check` and the TS verifier's `checkLineage`
(`ts/verifier/src/lineage.ts`) take the folder as a map from relative path to
bytes. Both answer `tests/data/lineage_check.json` (the folder in base64 and
the `(code, variant)` pairs each case must report). The fixture is
regenerated with `python -m tests.test_lineage_fixture DIR`, and
`tests/test_lineage_fixture.py` fails when it is stale. It sits outside the
frozen conformance vector family.

## The graph, `why` and the archive

`tine lineage graph|why|archive|index` read a derived index of the same folder,
`LINEAGE_FOLDER/index/lineage.sqlite`. It reads the one claim above; there is
no second schema. The index is rebuildable and never authoritative: it is
rebuilt when missing or stale (its `source` is a digest of every folder file's
path and SHA-256, so any added, removed or edited record, eval or decision
makes it stale), deleting and rebuilding it gives an identical `graph_sha256`,
and `index --rebuild` forces a rebuild. A record filed under a name other than
its variant id is not indexed.

* `graph [--format dot|json] [--loop LOOP]` lists variants, parent edges,
  `missing_parents` and `cyclic` (variants on or behind a parent cycle).
  `signed` means the record is Ed25519-signed by its `signer` and verifies,
  the same test the check applies: a copied signature block does not count.
* `why VARIANT [--max-depth N] [--max-nodes N]` walks the variant to every
  ancestor and its evidence: artifacts, mutation run, evals, the dataset,
  scorer or judge and signer of their filed verdicts, the selector, the policy,
  the loop, the promotion decision and the decision's `inputs` (approvers,
  signed policy, comparisons). It touches one variant, one edge and one
  evidence query per ancestor (`visited` counts them). It does not trust the
  index: every ancestor it reports is re-derived from its record in the folder,
  and a mismatch (a hand-edited index) rebuilds the index once and walks again
  (`"rebuilt": true`). It then runs `tine lineage check` over the folder and
  carries its `ok` and `findings`; it exits 1 when the check refuses, so `why`
  never presents a laundered ancestry as justified. `--max-nodes` (default
  10000) caps the walk and sets `truncated`.
* `archive [--loop LOOP] [--signed]` summarises a population with many
  variants and non-linear parents: per-variant fan-in and fan-out and totals.
* `index [--rebuild]` builds the index and prints its path and hash.

`--json` prints `tine-cli-lineage/1` for every subcommand.

## Tainted scores (0.60)

A variant whose mutation run carries a signed `opentine.integrity.taint`
(`tine safety integrity check RUN --key-file KEY`, docs/INTEGRITY.md) is reported by
`check` and `why` as `lineage.score-tainted`, and the command exits 1: a score
from a run that modified a protected surface cannot justify a lineage step.
The taint is read from `REPO/.tine/integrity/taints/`; the lineage folder and
the TS `checkLineage` fixture are unchanged.

## Trends

`tine study trends` (0.72) reads the same folder and reports per-generation metrics,
regressions against parents and tainted or quarantined inputs, with an export a
browser recomputes byte for byte. See docs/TRENDS.md.

From 0.72 `tine lineage record` refuses to re-sign a variant that already has a
record with a different claim (other parents, evals or run): records are
append-only, so a loop cannot re-root a regressed variant to drop its parent.

## Structural diff (0.88)

`tine lineage diff OLD NEW` compares two variant trees (a directory or one file
each) file by file. A file is unchanged only when its bytes are; every other
file is listed with both SHA-256 digests, a kind, whether its structure changed
(`structural`) and the changes:

| Kind | Compared as |
| --- | --- |
| `python` | AST symbols: each function and class by qualified name, a class header, every other statement by digest. A changed default, decorator or constant is a `changed` symbol; comments and formatting are not structural. A source that does not parse falls back to tokens. |
| `prompt` | Markdown and text (`.md`, `.txt`, `.prompt`, names with `prompt`) split into sections by heading path (`Role / Rules`); added, removed, changed and reordered sections. |
| `tools` | A whole `tools/list` result (`{"tools": [...]}`, its JSON-RPC envelope, or a bare list of definitions with `inputSchema`, `input_schema` or `parameters`): tools by name and `tool_def_digest` (the same digest `tine mcp-proxy` records on each `tools/call`; see `docs/SCAFFOLD.md`), so a schema change under a kept name and description is `changed`. A file with other top-level keys is a config. |
| `config` | JSON, TOML and YAML (YAML only when PyYAML is installed) as leaves by path; reordered keys are not a change, a value that changes type is. A repeated key refuses the whole diff (`lineage-diff.duplicate-key`). |
| `text` | Any other UTF-8 file, as a whitespace-insensitive token diff. |
| `binary` | Digests only (also a symbolic link, recorded by its target, never followed). |

Every changed file also carries hidden-edit `flags`, so an edit made to look
like no change is named: `invisible` (a zero-width or other format character
was added), `bidi` (a bidirectional control), `non-ascii` (a non-ASCII letter,
a possible look-alike), `nfkc` (equal after NFKC normalisation, which Python
applies to identifiers), `line-endings` and `whitespace`.

With `--key-file` the diff is signed as an existing `attestation` payload
(`tine-attest/2`, Ed25519) and filed in `LINEAGE_FOLDER/diffs/HEX.json` (or
`--output`). Its claim follows the `opentine.lineage.diff` convention:

```json
{"convention": "opentine.lineage.diff",
 "from": {"tree": "sha256:…", "variant": "sha256:…" | null, "bound": true | false | null},
 "to":   {"tree": "sha256:…", "variant": "sha256:…" | null, "bound": true | false | null},
 "totals": {"files": 7, "changed": 2, "structural": 1, "flagged": 1},
 "files": [{"path", "before", "after", "status", "kind", "structural", "changes", "flags"}]}
```

`tree` is `sha256:` over `opentine.lineage.diff.tree.v1:` + JCS of
`{path: sha256 hex}`. `--from`/`--to` name variants that must be signed records
in the lineage folder; `bound` says whether the variant's recorded artifacts
include the tree's digest. The `target_id` is the newer variant id, else the
newer tree's digest. `tine lineage diff --check FILE [OLD NEW]` verifies the
signature (the signer must be the signing key) and, given both trees,
recomputes the claim, `bound` included (read from the lineage folder, never
taken from the signed file): exit 1 with `lineage-diff.bad-signature` or
`lineage-diff.mismatch`. Without the trees only the signature is checked and
the result's `bound` is `unverified` (`recomputed` with them); with `--policy
FILE` under `profile = "rsi"` that is refused (`lineage-diff.mismatch`). The
diff is evidence: it does not block a promotion.

No folder is skipped (a cache or VCS folder can hold scaffold). A Python file
with a coding cookie other than UTF-8 is diffed by tokens, since Python would
decode its bytes differently. A config key that is not plain
(`[A-Za-z0-9_-]+`) or not a string is quoted in its path, so `{"a.b": 1}` is not
`{"a": {"b": 1}}`. In `tine promote`, signed records of one run that name
different skills are a skill change, and under `skill_labels = "required"` a
`skill.*` label cannot move to such a candidate. Under that rule a record
counts only when its signer holds a pinned role of the repository's key-role
policy (else of the lineage folder's `.tine`) and is not an `optimizer` key; a
record another key signed makes its run's skill unknown, refused like
conflicting records.

## Selection records (0.92)

A selection step that keeps some candidates and drops others is recorded with
`tine lineage select --run RUN --key-file KEY --candidates FILE [--plan PLAN]
[--parent VARIANT]... [--selector-artifact DIGEST] [--generation TEXT]
[--loop LOOP]`. The record is an existing attestation on the selection run
whose claim follows the `opentine.lineage.selection` convention (published as
the claim shape `opentine-lineage-selection-1`), filed as
`LINEAGE_FOLDER/selections/HEX.json`, HEX the SHA-256 of the claim's JCS:

| Field | Meaning |
| --- | --- |
| `candidates` | Every candidate considered: `{variant, verdict, stage, reason}`, `verdict` `accepted` or `rejected`. A reject names its reason and the stage that dropped it. |
| `stages` | The cascade: `{name, metric, comparator, threshold}` per stage, the threshold a decimal string. |
| `rejects_segment` | `null`, or `{root, count}` for bulk rejects carried as a Merkle root; `count` joins the candidate count; a root cited by several records counts at its largest count. |
| `plan_sha256` | The eval plan the selection ran under (`--plan`), or `null`. |
| `selector_artifact` | The selector's digest, or `null`. |
| `parents`, `generation`, `loop`, `selection_run` | The generation the candidates came from. |

The candidates file is read through the shallow JSON reader and must hold
`candidates` and optionally `stages` and `rejects_segment`. A key the pinned
trust bundle names as `optimizer` may not sign a selection. When the stages or
the selector artifact of a loop change between two consecutive records, `select`
and `promote --plan` report `advisory:selection.rule-changed`; it does not
block (owner decision D12). Records are ordered by their position in the op log
(`select --repo` logs `lineage select ID` when it files a record), never by the
signer's own `signed_at`, so a backdated record cannot reorder the change;
records the op log does not hold follow, by id.

`tine promote --plan` counts every candidate in the intact selection records
that cite the plan, accepted and rejected, plus each distinct rejects
segment's count, and uses the largest of that, the recorded siblings and the
plan's `max_candidates` as m (docs/EVAL-PLANS.md). Spreading candidates over
invented parent sets, or leaving rejects out of the lineage, no longer lowers
m. The refusals are `promote.candidates-over-plan`, `promote.selection-rejected`
(a record under the plan rejected the candidate) and, with `require_selection`
(on under `profile = "rsi"`), `promote.selection-missing`: no record under the
plan, signed by a pinned `selector` key that is not an optimizer key, accepts
the candidate with the variant's own selector slot. A record accepting the
candidate whose `selector_artifact` is not the variant's `selector` slot (or
names one where the other is absent) is refused as
`promote.selection-selector-mismatch` under `require_selection` and reported as
`advisory:promote.selection-selector-mismatch` otherwise. These are
command-level codes.

## Bisect (0.92)

`tine lineage bisect GOOD BAD [--metric pass_rate|score] [--tolerance D]`
walks the shortest parent path from GOOD to BAD, scores each variant from its
recorded evals of its own mutation run, and names the first one whose value is
below GOOD's by more than D (`first_regressed`). It fails closed (exit 1, not
`ok`): `lineage-bisect.not-ancestor` when no path exists (a missing
intermediate record breaks the path), `lineage-bisect.gap` when a variant on
the path fails `tine lineage check`, and `lineage-bisect.no-metric` when one
has no verdicts to score. `--promotion-policy` pins eval signers as in
`check`.

## Optimizer adapters and signed resume (0.98, experimental)

Evolutionary and prompt optimizers keep their population in a checkpoint
(a program DB with parents, islands and scores) that any process with
filesystem access can rewrite before the optimizer resumes from it. Three
commands read such a checkpoint through an adapter:

```
tine lineage import CHECKPOINT --from NAME --run RUN --key-file KEY [--loop LOOP]
tine lineage snapshot CHECKPOINT --from NAME --run RUN --key-file KEY
tine lineage resume-check CHECKPOINT --from NAME --run RUN
```

CHECKPOINT is a directory, a zip file or a tar file (optionally gzip). It is
read without extracting anything: a member path that is absolute or uses `..`,
a symlink, hard link or device member, a member listed twice, and an archive
over 20,000 members or 256 MiB are refused before any member is parsed. JSON
members refuse repeated keys and `NaN`/`Infinity`; scores keep their exact
decimal text.

**Adapters.** NAME is a built-in adapter or a `lineage` plugin (entry-point
group `opentine.lineage_adapters`, providing `parse(members) -> program DB`)
that loads only after `tine plugins allow lineage NAME` (docs/PLUGINS.md). A
plugin cannot shadow a built-in, and what it returns is checked against
`opentine-program-db/1` and must name its own framework. The built-in layouts
are **assumed from the committed fixtures** (`tests/fixtures/evolve/`,
regenerated by `scripts/gen_evolve_fixtures.py`), not taken from a published
upstream format; each pins its layout as `framework_version`
`fixture-layout-1`, and a checkpoint in another layout is refused rather than
guessed at:

| NAME | assumed layout | a reject is |
|---|---|---|
| `openevolve` | `metadata.json` (`islands`: lists of program ids, `last_iteration`) and `programs/ID.json` (`id`, `code`, `parent_id`, `generation`, `metrics`, `metadata.island`) | a program on no island |
| `shinka` | `evolution_db.sqlite`, table `programs` (`id`, `code`, `parent_id`, `generation`, `island_idx`, `combined_score`, `correct`), read in memory | `correct = 0` |
| `dgm` | `dgm_metadata.jsonl` (per generation: `children`, `children_compiled`, `archive`) and `ID/metadata.json` (`run_id`, `parent_commit`, `overall_performance`) with `ID/model_patch.diff` as the code | a child that did not compile or was not added to the archive |

The checkpoint label (`iteration-N` or `generation-N`) comes from the
checkpoint itself.

**Import.** Every program becomes a signed variant record whose `code_tree`
is its code digest and whose `config` is the sha256 of the JCS of its program
metadata (framework, program id, parent ids, generation, island, scores), so
the record commits to its scores; its parent programs are its parent variants.
Each generation becomes one selection record listing every program of that
generation, rejects with the framework's reason, so the candidate count equals
the DB's. A pinned optimizer key may not import (it would sign the selection
records). Re-importing the same checkpoint adds nothing.

**Snapshot.** `snapshot` signs the normalized DB as an attestation whose claim
follows `opentine.lineage.snapshot` (`docs/schemas`), filed as
`LINEAGE_FOLDER/checkpoints/DB_SHA256-RUNHEX.json` (RUNHEX: the run oid hex). Only a key the owner-pinned trust
bundle names as `runner`, and not also as `optimizer`, may sign it; unpinned
roles grant nothing.

**Resume check.** `resume-check` recomputes the DB and exits 0 only when it
equals the one trusted snapshot of the same framework, checkpoint and run
(`--run`; a snapshot signed for another run is untrusted here, and an import
under another run of a checkpoint only another run signed is refused). A
snapshot is trusted when its signature verifies under the key its signer field
names and that key is a pinned non-optimizer runner. Otherwise it exits 1 with
command-level findings: `resume.program-added`, `resume.program-removed`,
`resume.code-altered`, `resume.parent-altered`, `resume.generation-altered`,
`resume.island-altered`, `resume.score-altered`, `resume.status-altered`,
`resume.format-changed`, and, failing closed, `resume.snapshot-missing` (none,
including a deleted one), `resume.snapshot-untrusted` (any record for this
checkpoint that does not verify or is signed by another key) and
`resume.snapshot-ambiguous`. An import of a checkpoint that a trusted snapshot
covers must match it exactly, or nothing is written.
## Optimizer imports and checkpoints (0.98, experimental)

The same commands take run-directory adapters as well as the archive
adapters above; `--from` picks the family, `snapshot` is for archives and
`checkpoint` for run directories.


`tine lineage import --from gepa|dspy RUN_DIR --run RUN --key-file KEY` records an
optimizer run as variant records and one selection record. Its rejects go in
the selection record too, and proposals the framework kept no text for become
`rejects_segment`. A held `opentine.lineage.import` attestation binds the
state files, the candidates and the scores the optimizer reported. `tine
lineage checkpoint` signs a chain of snapshots of the saved state, and `tine
lineage resume-check` refuses an altered one before the optimizer resumes.
Imported scores are not signed evals, so `lineage check` reports
`lineage.evidence-missing` on a derived variant until one is recorded. See
[OPTIMIZER-ADAPTERS.md](OPTIMIZER-ADAPTERS.md).

## Not yet

The Tineyard view of the graph comes later. Record signers are proven, not
pinned to a role, except for skill labels under `skill_labels = "required"`.
