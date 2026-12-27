# Optimizer adapters (experimental)

0.98 adds `tine lineage import`, `tine lineage checkpoint`, `tine lineage
snapshot` and `tine lineage resume-check`. They read the run directory or
checkpoint archive a prompt or program optimizer writes and record it with the existing lineage records. They also refuse a
saved state that changed after it was signed, before the optimizer loads it
again.

The adapters are **experimental**. Upstream run-directory layouts change
between releases, so each adapter names the release it was written against.
The layout it reads is listed below. The test fixtures under
`tests/fixtures/optimizers/` are hand-made in that layout. They are not output
of a real run. No framework is installed or fetched by tests or CI. Where a
field is not documented upstream, this page says that the adapter assumes it.

| `--from` | written against | reads |
|----------|-----------------|-------|
| `gepa`   | `gepa==0.1.4`   | `candidates.json`, `run_log.json` |
| `dspy`   | `dspy==3.5.0`   | a `dspy.GEPA` log directory (as `gepa`), or MIPROv2's `evaluated_programs/` plus `trial_logs.json` |

A third-party adapter is an entry point in the `opentine.optimizers` group
([PLUGINS.md](PLUGINS.md)). It loads only after `tine plugins allow optimizer
NAME`, and it cannot shadow a built-in name. Its object provides `pinned` (the
release it is written against), `state_globs` (the files a checkpoint covers)
and `read(run_dir)`, which returns the neutral shape in
`opentine/_optimizer_adapters.py`. That shape is the interface every
run-directory adapter shares.

### Archive adapters

The evolutionary frameworks are read from a checkpoint archive (a directory,
zip or tar) instead, through a second family of adapters: the `lineage`
plugin kind and the built-ins below, which return an `opentine-program-db/1`
program DB. `--from` picks the family. Archives are signed with `tine lineage
snapshot` (claim convention `opentine.lineage.snapshot`) rather than
`checkpoint`; the layouts, reject semantics and finding codes are in
[LINEAGE.md](LINEAGE.md#optimizer-adapters-and-signed-resume-098-experimental).
Items marked **[U]** are unverified against upstream.

| `--from` | pinned as | written against |
|----------|-----------|-----------------|
| `openevolve` | `fixture-layout-1` | **[U]** no upstream release checked; layout assumed from the committed fixtures |
| `shinka` | `fixture-layout-1` | **[U]** no upstream release checked; the `programs` table columns are assumed |
| `dgm` | `fixture-layout-1` | **[U]** no upstream release checked; reject meaning (not compiled, not archived) is assumed |
| `gepa` | `gepa==0.1.4` | field names read from that release's source |
| `dspy` | `dspy==3.5.0` | field names read from that release's source; undocumented fields are marked as assumed below |

A checkpoint in another layout is refused, never guessed at.

## What is read, and what is never read

Every JSON file is parsed through the shallow parser under a 64 MiB cap, and
duplicate keys are refused. **No pickle is ever loaded.** Unpickling runs code,
and an optimizer's own saved state is exactly what a candidate with
filesystem access can rewrite. GEPA's `gepa_state.bin` is a pickle. A
checkpoint still covers it byte for byte, so `resume-check` refuses an
altered pickle before GEPA reloads it, but the importer never opens it.

### `gepa` (gepa 0.1.4)

`GEPAState.save` writes `gepa_state.bin` beside two JSON files. The field
names below were read from the 0.1.4 source.

- `candidates.json`: the candidate pool, one `{component: text}` map per
  program index. Program 0 is the seed.
- `run_log.json`: one trace entry per iteration. An entry that added a program
  names it in `new_program_idx` (or `new_program_indices`). Its parent is
  `selected_program_candidate`, or for a merge (`merged: true`) the first two
  of `merged_entities`. Scores are the sums of `subsample_scores` and
  `new_subsample_scores` (`new_program_subsample_scores` for a merge).
- An entry that names no new program is a proposal GEPA did not accept. GEPA
  keeps no text for it, so it becomes an *unrecorded reject*: a row in the
  selection record's `rejects_segment` (an RFC 6962 Merkle root over the rows'
  JCS, and a count).
- A pool program with no trace entry is refused: the log is incomplete.
- The run is named by its seed: `seed:` and the sha256 of program 0's JCS.
- Checkpoints cover `gepa_state.bin`, `candidates.json` and `run_log.json`.

The validation subscores and Pareto front live only in the pickle, so the
import does not record them.

### `dspy` (dspy 3.5.0)

- A directory holding `candidates.json` is a `dspy.GEPA(log_dir=...)` run
  (DSPy hands the directory to GEPA) and is read as `gepa`.
- `MIPROv2(log_dir=DIR)` saves every evaluated program with `Module.save` as
  `DIR/evaluated_programs/program_N.json` (`program_-1.json` is the
  unoptimized program). DSPy keeps trial scores in memory only
  (`compiled.trial_logs`). This adapter therefore also needs
  `DIR/trial_logs.json`: that dict written as JSON, with its `*_program`
  objects dropped and the `*_program_path` and score fields kept. **That file
  is this adapter's convention, assumed from the fixtures. It is not a DSPy
  format.** For example:

  ```python
  logs = {n: {k: v for k, v in t.items() if not k.endswith("_program")}
          for n, t in compiled.trial_logs.items()}
  Path(DIR, "trial_logs.json").write_text(json.dumps(logs))
  ```

- A program path is reduced to its file name and must name a file in
  `evaluated_programs/`. Any other path is refused.
- Trial 1 is the unoptimized program. Every other trial is its child. The
  fully evaluated trial with the highest `full_eval_score` (the earliest on a
  tie) is accepted. Every other trial is rejected with its score, or as
  "minibatch only". Two trials of one program are one variant.
- The DSPy version saved in a program's `metadata` is recorded. When it
  differs from the pinned release, the import adds
  `advisory:lineage.import-version`.

## `tine lineage import --from NAME RUN_DIR --run RUN --key-file KEY`

RUN is the optimizer's run in the repository. Signed with KEY, the import
writes:

- one lineage variant record per distinct candidate (`opentine.lineage.variant`
  on RUN). The artifact is the sha256 of the candidate's canonical content in
  the `prompt` slot, and the parents are its parents' variants. A variant
  already in the lineage folder is kept as it is, because records are
  append-only.
- one selection record (`opentine.lineage.selection`, docs/LINEAGE.md): every
  candidate, accepted or rejected with the adapter's stage and reason, plus
  the unrecorded rejects as `rejects_segment`.
- an attestation on RUN under the claim convention `opentine.lineage.import`
  (shape `docs/schemas/opentine-lineage-import-1.schema.json`). It records the
  adapter and pinned release, `experimental: true`, the source run, every
  state file's sha256, each candidate's variant, parents and scores, the
  selection record, and the unrecorded-reject count. It is held under
  `lineage-import:RUN`, and `tine repo hold release` refuses that prefix.

Scores are what the optimizer reported. They are **not signed evals**.
`tine lineage check` reports `lineage.evidence-missing` on an imported derived
variant until a signed eval is recorded for it, and a promotion still needs
its own eval.

The import refuses, with exit 1 and command-level `lineage.*` codes:

| code | when |
|------|------|
| (none, `duplicate: true`) | the same state was already imported under RUN: nothing is written |
| `lineage.import-conflict` | RUN already holds an import of other state (a continued run is imported under a new run) |
| `lineage.import-duplicate` | the same state (source run and state-file digests) is already imported under another run, through any adapter |
| `lineage.optimizer-signer` | KEY is an optimizer key in the trust bundle |
| `resume.*` | RUN has checkpoints and the directory is not the newest one (below) |

When RUN has no checkpoint, the import succeeds with
`advisory:lineage.import-unchecked`. Take a final checkpoint when the run ends
if the import should be checked against one.

## `tine lineage checkpoint` and `tine lineage resume-check`

`checkpoint --from NAME RUN_DIR --run RUN --key-file KEY [--label TEXT]` hashes
every file the adapter's `state_globs` match. It refuses symlinks and paths
that leave the directory. It signs the file list as an attestation on RUN
under `opentine.lineage.checkpoint`
(`docs/schemas/opentine-lineage-checkpoint-1.schema.json`), held under
`lineage-checkpoint:RUN`. Checkpoints form a chain: `seq` 1 names no
`previous`, and each next one names the head before it. One key signs the
whole chain, and an optimizer key signs none.

`resume-check --from NAME RUN_DIR --run RUN [--checkpoint ATTESTATION]
[--signer FPR]` compares the directory with the chain head. Run it before the
framework resumes. It is `ok` only when nothing differs, and it exits 1
otherwise. It also fails closed when there is no checkpoint. The codes are
command-level:

| code | meaning |
|------|---------|
| `resume.no-checkpoint` | no signed checkpoint names RUN |
| `resume.checkpoint-fork` | more than one root or head: another record forked the chain |
| `resume.chain-broken` | a link changes signer, skips a number, or names a missing record |
| `resume.not-head` | `--checkpoint` is not the newest (a rollback to older state) |
| `resume.signer-mismatch` | the chain's signer is not `--signer` |
| `resume.optimizer-signer` | the chain's signer is an optimizer key (checked by `import` too) |
| `resume.adapter-mismatch` | the checkpoint was taken by another adapter |
| `resume.wrong-run` | the directory belongs to another source run |
| `resume.file-missing`, `resume.file-added`, `resume.file-altered` | a state file differs (an edited score, a swapped candidate) |
| `resume.unreadable` | the adapter cannot read the directory; the hashes are still compared |

Only signed records count. An unsigned record, or one whose signer is not the
key that signed it, is ignored. A record signed by another key cannot extend
the chain: it either forks it or breaks it, and either one is a finding.

## Parsing limits

A score is a finite decimal of at most 34 significant digits with an adjusted
exponent between -100 and 100; anything else (NaN, infinity, a bool, a huge
exponent) refuses the read. Sums and differences of scores are computed
exactly or refused, never rounded. A signed checkpoint record whose `seq`,
`previous` or `files` is malformed makes the chain `resume.chain-broken`:
it is never skipped.
