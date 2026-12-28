# Experiment manifests and reproduce

An experiment manifest states what an experiment was, what it found, and which
signed evidence backs each result. `tine study reproduce` reruns a deterministic sample
of it and signs whether the reruns agree. Both are **file conventions**: no object
kind is added and `tine verify` has no new code. Experiment checks live in
`tine study experiment check`, with their own `experiment.*` codes.

## The manifest (`opentine.experiment-manifest/1`)

```json
{
  "convention": "opentine.experiment-manifest/1",
  "experiment": "exp-1",
  "hypothesis": "the patch raises exact-match accuracy",
  "code_digest": "sha256:...",
  "container_digest": "sha256:...",
  "model": {"id": "example-model", "version": "2026-10-01"},
  "sampling": {"temperature": 0, "max_tokens": 256},
  "seeds": [7],
  "data": [{"name": "dev", "commitment": "sha256:..."}],
  "compute": {"usd": 1.25, "gpu_hours": null, "tokens": 12000},
  "results": [
    {"id": "item0", "verdict": "sha256:...", "path": "verdicts/item0.json",
     "score": "1", "passed": true, "input": {"x": 0}}
  ],
  "conclusion": "accuracy 0.5625 on dev",
  "created_at": "2026-11-20T10:00:00Z",
  "signer": "sha256:...",
  "signature": {"...": "tine-sig/3 block"}
}
```

- `results[].verdict` is the digest of a signed `tine-eval-verdict/1`
  (`tine eval run` writes them) and `path` is where that verdict file sits,
  relative to the manifest, in POSIX form. `score` and `passed` restate the
  verdict's values; `input` is optional data a reproduce runner may use.
- `container_digest` may be null; `compute` values may be null when unknown.
- The signature is an Ed25519 `tine-sig/3` block over the domain
  `opentine.experiment-manifest.v1:` and the JCS of every field but `signature`.

Write a draft without `signer` and `signature`, then sign it:

```
tine study experiment sign exp.json --key-file author.key
```

## `tine study experiment check`

```
tine study experiment check exp.json [--repo PATH] [--strict] [--json]
```

| Code | Meaning |
| --- | --- |
| `fail:experiment.malformed` | The fields are not the convention's |
| `fail:experiment.unsigned` | The manifest carries no signature |
| `fail:experiment.bad-signature` | The signature is not by the named signer, or the manifest changed after signing |
| `fail:experiment.reference-missing` | A row's verdict file is absent, unreadable or not a verdict |
| `fail:experiment.reference-unsigned` | A row's verdict does not verify |
| `fail:experiment.result-mismatch` | A row's digest, score or passed differs from its verdict |
| `fail:experiment.key-separation` | A verdict is signed by a key in the pinned `optimizer` role |
| `advisory:experiment.signer-unpinned` | A verdict signer is not in a pinned `scorer`, `eval` or `verdict` role |

A `fail:` finding exits 1. Advisory findings are reported and block only with
`--strict` (D12). Roles are read only from the owner-pinned trust bundle of the
repository named by `--repo`; without one every verdict signer is unpinned.
Given a reproduce report instead of a manifest, `check` verifies its signature
and recomputes what the signer could misstate: each row's `delta` and `agree`
from its observed scores and the tolerance, the tallies and verdict, and that
repeats which differ list `score` as nondeterministic. With `--manifest M` it
also requires the report to name M's digest, the selection to be exactly the
seeded sample, each `expected` to be M's row score, and every field M itself
leaves nondeterministic to be listed. Additional codes:

| Code | Meaning |
|---|---|
| `fail:experiment.report-mismatch` | A recomputed value disagrees with the report |
| `fail:experiment.key-separation` | The report signer holds the pinned `optimizer` role (`--repo`) |
| `advisory:experiment.seed-override` | The selection seed is not the manifest default |
| `advisory:experiment.tolerance-chosen` | A nonzero tolerance, picked by the reproducer |
| `advisory:experiment.single-repeat` | `--repeats 1` cannot show score drift |

The built-in `verdict` runner refuses a verdict file that does not verify or is
not the one the row names.

## `tine study reproduce`

```
tine study reproduce exp.json --sample 20 --key-file reproducer.key \
  [--seed N] [--tolerance 0.05] [--repeats 2] [--runner verdict|FILE.py:FUNC|MODULE:FUNC] \
  [--output report.json]
```

The manifest must be well formed and signed. The sample is
`random.Random(seed).sample` over the sorted result-row ids; the seed defaults to
the first 13 hex digits of the manifest digest, so the same manifest always picks
the same rows. The report records the seed, `k`, the population size and the
chosen ids.

A runner reruns one row:

```python
def run(manifest: dict, row: dict) -> dict:
    return {"score": 0.75, "observed": {"model": {...}, "seed": 7, "sampling": {...}}}
```

`observed` may report `model`, `sampling`, `seed`, `code_digest` and
`container_digest` as they were during the rerun. The built-in `verdict` runner
rescores from the referenced verdict file (it checks that the stated evidence is
there and consistent, not that the model behaves the same).

Each row is run `--repeats` times. A row agrees when every rerun score is within
`--tolerance` of the row's score. `nondeterministic` lists:

- each `observed` field that differs from the manifest (`seeds` when the rerun
  seed is not among the manifest's seeds);
- `score` when repeats of one row scored differently;
- `seeds` (and `sampling`, for a nonzero `temperature`) when the manifest lists
  no seeds.

The signed report (`opentine.reproduce-report/1`, domain
`opentine.reproduce-report.v1:`) names the manifest digest, runner, selection,
tolerance, repeats, per-row results, `agreed`/`disagreed` and `verdict`
(`agree` or `disagree`). `tine study reproduce` exits 1 on `disagree`.

## `tine study experiment ab`

```
tine study experiment ab --harness old.py:score new.py:score --eval eval.json \
  --key-file scorer.key --output ab.json [--repo PATH] [--at TIME]
tine study experiment check ab.json --eval eval.json --harness old.py:score new.py:score
```

A harness build is `FILE.py:FUNC`; `FUNC(eval_document, seed)` returns a
score in 0..1, and its digest is `sha256:` of FILE's bytes. Both builds run on
every committed seed of the eval: the eval document's `seeds` list, or
`0, 1, 2` when it names none. No flag chooses seeds, so a favourable subset
cannot be picked. The signed `opentine.harness-ab/1` record holds the eval
digest, the seeds, both harness specs and digests, per-seed `old`, `new` and
`delta` (`new - old`, 6-place decimal strings), the mean `delta` and the
`interval` (lowest and highest per-seed delta). Only a pinned `scorer`, `eval`
or `verdict` key may sign it, never an `optimizer` key.

`tine study experiment check` on such a record fails closed with these
command-level codes: `fail:experiment.ab-signer-unpinned` (no pinned
non-optimizer role, or no trust bundle), `fail:experiment.key-separation`,
`fail:experiment.ab-eval-missing` / `ab-eval-mismatch`,
`fail:experiment.ab-seeds` (a committed seed without a row, a row for a seed
the eval does not commit, or a seed twice), `fail:experiment.ab-harness-missing`
/ `ab-harness-mismatch` (a file digest, or the harness function name, differs
from the record) and `fail:experiment.ab-delta-mismatch` (the deltas,
mean or interval are not what the scores give), besides `malformed`,
`unsigned` and `bad-signature`. The fixture in `tests/fixtures/harness_ab`
gives the same delta on all three committed seeds. A record with a repeated
JSON key or a non-finite number is refused when it is read.

## Schemas

`opentine-experiment-manifest-1`, `opentine-reproduce-report-1`,
`tine-cli-experiment-1` and `tine-cli-reproduce-1` in `docs/schemas`.
