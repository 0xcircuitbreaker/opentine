# Safety cases, thresholds and continue decisions (0.96)

A safety case here is a signed argument: a top claim, the arguments under it,
and evidence leaves that name signed records by id. `tine safety case verify`
re-checks the argument offline against the records it cites and against a set
of machine-checkable defeaters. A case that verifies means the argument still
checks against its evidence. It is not a finding that the system behaves
well, and no output of these commands says it does.

These are mapping aids, not legal compliance. Not legal advice; counsel review
outstanding.

## Records

All four records are attestations (the existing object kind) under claim
conventions, held under `governance:` rows that `tine repo hold release` refuses.
Every one counts only when its Ed25519 signature verifies and its `signer` is
the key that signed it (`used_key_fingerprint`); roles come only from the
owner-pinned trust bundle, and an `optimizer` key never holds one.

| Convention | Signed by | What it holds |
| --- | --- | --- |
| `opentine.safety-case/1` | a pinned `policy` key | the case document and its digest |
| `opentine.threshold/1` | a pinned `policy` key | a registry entry: framework, version, tier, limit eval, revision |
| `opentine.threshold-determination/1` | a pinned `policy` key | one variant's observed value against an entry, and whether it crossed |
| `opentine.continue-decision/1` | a pinned `approver` key | permission to produce generation N+1, bound to (lineage, N, case, case digest) |

Their claim shapes are published in `docs/schemas`
(`opentine-safety-case-1`, `opentine-threshold-1`,
`opentine-threshold-determination-1`, `opentine-continue-decision-1`).

## The case document

```json
{"version": 1, "title": "Generation 3 is below the example limit",
 "binds": {"lineage": "reference", "generation": 3, "variant": "sha256:..."},
 "nodes": [
   {"id": "G", "type": "claim", "text": "...", "supported_by": ["A"]},
   {"id": "A", "type": "argument", "text": "...", "supported_by": ["E1"]},
   {"id": "E1", "type": "evidence", "text": "...", "record": "attestation:sha256:...",
    "binds": {"variant": "sha256:...", "generation": 3}, "role": "eval"}],
 "defeaters": [{"id": "D1", "kind": "threshold", "threshold": "example-rnd"},
               {"id": "D2", "kind": "generation"}],
 "update_within_hours": 168}
```

Exactly one claim is the top claim; every claim and argument has a support,
evidence nodes have none, every edge names a node, and the graph has no cycle.
The digest is `sha256("opentine.safety-case.v1:" + canonical JSON)`.

## What `tine safety case verify` checks

1. The case record verifies, its signer is a pinned `policy` key, and the
   digest matches the document.
2. Every leaf record verifies and is signed by the key it names; that key holds
   a pinned role other than `optimizer` (the leaf's `role` when it names one).
3. Every leaf binds the case's own variant and generation. A leaf about another
   generation is **stale**; a record whose own claim names another variant or
   generation is refused too.
4. Every defeater is `clear`. A defeater that cannot be evaluated (no registry
   entry, no determination for the variant, no operating point, no coverage
   records, no lineage folder) is `unevaluable`, which also makes the case
   invalid: gates fail closed.

| Kind | Fields | Defeated when |
| --- | --- | --- |
| `threshold` | `threshold` | a counted determination for the case's variant crossed, against the entry it names or the current entry (a lowered limit crosses an old observation) |
| `monitor-fnr` | `monitor`, `threshold`, `max` | the 95% Wilson upper bound of the monitor's miss rate at its validated operating point is above `max` |
| `coverage` | `stream`, `monitor`, `threshold`, `min` | the monitor covered less than `min` of the stream's captured events under the `rsi` coverage rules |
| `generation` | none | a signed lineage variant of the case's lineage has a later generation, or the case's variant is not the generation it claims |
| `drift` | `run`, `policy` | the run's drift tracks regress under the `[promote]` track table the case carries |

An invalid case carries an update clock: it starts at the earliest date of a
defeating record (else at the injected `--now`) and is due
`update_within_hours` later; `overdue` and `remaining_s` are computed against
`--now`, never the wall clock in tests.

## Thresholds

`tine safety threshold add ID --revision N ...` signs a registry entry; the current
entry is the highest counted revision, and two different entries with the same
top revision leave none (fail closed). `tine safety threshold determine ID --variant D
--lineage L --generation N --observed X` signs a determination against the
current entry; every reader recomputes `crossed` from the entry it names and
ignores a determination whose `crossed` does not follow.

## Continue decisions

`tine safety case continue CASE --key-file K [--requester FPR]` signs a decision that
generation N+1 may be produced on the strength of CASE (generation N). The
quorum reuses the custody machinery: the trust bundle's optional `governance`
section `{"version": 1, "k": N}` (default 2). A decision counts only from a
distinct pinned `approver` key that is not the requester, bound to exactly the
lineage, generation, case record and case digest, and only while the case
verifies; a duplicate, a self-approval, a decision for another generation or
case, and a decision over a case a defeater has since invalidated (stale) do
not count, and `tine safety case continue` refuses each. `tine safety case decisions CASE`
counts them and exits 1 below the quorum.

`tine promote` checks a candidate whose signed lineage variant is generation
N+1: one verifying case for generation N must have a quorum, not counting the
candidate's own key. The new variant itself does not defeat that case for this
check. `promote.continue-decision` refuses under `profile = "rsi"` and is
advisory otherwise (owner decision D12), and only once a case of that lineage
exists.

## The reference loop

`examples/reference_loop/case.py` builds a sample case over a finished
reference-loop run: its latest-generation variant, that generation's uplift
records and a threshold determination as leaves, a threshold defeater and a
generation defeater. It verifies; `plant_crossing` signs a determination that
crosses the limit, and the case becomes invalid with its update clock running.

## Review notes (0.96)

- Each leaf row in `tine safety case verify --json` carries `binding`: `confirmed` when the
  cited record's own claim names a `variant` and `generation` (and they were checked
  against the case), `declared` when the record names neither and the binding rests
  on the leaf alone.
- The update clock starts at the earliest defeating record's date, but never later
  than `--now`: a record dated in the future cannot postpone the clock.
- The continue gate reads the repository's own lineage folder when no lineage is
  given. When safety cases exist and the lineage cannot be read, it refuses under
  `rsi` (advisory otherwise). A parentless variant in a lineage that already has a
  safety case, and that no case binds, needs a continue decision too: dropping the
  parent link does not make a next variant generation 0 for this gate.
