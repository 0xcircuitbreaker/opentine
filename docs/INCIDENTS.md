# Incident records and seeded report samples (0.96)

**Draft — not legal advice, pending counsel review.** The deadline rules and
compliance profiles are mapping aids, not legal compliance. OpenTine files
nothing: it records when an incident was discovered and computes how long
remains under each jurisdiction profile you name. Sending a report is your act.

## Incident records

```
tine incident record --id ID --discovered-at TIME --severity high --category death --profile gpai-cop --key-file KEY [--summary TEXT] [--evidence OID]... [--at TIME] [--repo PATH] [--json]
tine incident amend --id ID --discovered-at TIME --reason TEXT --key-file KEY [--at TIME]
tine incident status --id ID [--at TIME] [--strict] [--json]
tine incident list [--at TIME] [--json]
tine incident rules [--json]
```

A record is an attestation with the claim `opentine.incident/1`, signed by a
`policy` key pinned in the owner-signed trust bundle (an `optimizer` key never
counts), and held under `incident:<id>:<revision>`: never released, so a loop
cannot delete it. The signer field must name the key that signed.

- **UTC throughout.** `--discovered-at` takes any ISO 8601 instant with an
  offset and is stored as `YYYY-MM-DDTHH:MM:SSZ`; a time without an offset is
  refused. A discovery after the signing time (`--at`) is refused.
- **No silent moves.** `discovered_at` is fixed by the signature. Changing it
  takes `amend`: a new signed revision that names the record it amends and
  repeats that record's `discovered_at`, so both values stay on file.
- **Clocks never lengthen.** Deadlines count from the earliest `discovered_at`
  any revision signed. Moving the time later is recorded but does not extend a
  clock; moving it earlier shortens it.
- **Fail closed.** `status` checks every held revision: signature, signer
  binding and role, one record per revision, contiguous revisions, and each
  amendment repeating its predecessor. Any problem (a second, backdated
  "original", an amendment that rewrites history, a rules file that is missing)
  exits 4 and shows no clock. An elapsed deadline is advisory (exit 0) unless
  `--strict` (exit 1).
- **Linked evidence** must be objects of the repository when the record is
  signed; their ids are the attestation's evidence ids.

### Deadline rules

Rules are data in `opentine/data/incident-rules/` (`opentine-incident-rules/1`).
Each rule names the categories it covers, a window in hours from discovery and
the UTC range it is in effect for (`effective_from` inclusive,
`effective_until` exclusive). A rule whose range does not contain the discovery
instant is shown as `not-in-effect`. Every date is `"date_status":
"unconfirmed"` until counsel review records otherwise.

| Profile | Categories | Window | In effect from (UTC instant) |
|---|---|---|---|
| `sb-53` | `critical-safety-incident` | 15 days | 2026-01-01T08:00Z (unconfirmed) |
| `sb-53` | `imminent-risk-of-death-or-serious-injury` | 24 hours | 2026-01-01T08:00Z (unconfirmed) |
| `raise` | `critical-safety-incident` | 72 hours | 2027-01-01T05:00Z (unconfirmed) |
| `raise` | `imminent-risk-of-death-or-serious-injury` | 24 hours | 2027-01-01T05:00Z (unconfirmed) |
| `gpai-cop` | infrastructure disruption, cybersecurity breach, death, serious harm | 2, 5, 10, 15 days (Measure 9.3) | 2025-08-01T22:00Z (unconfirmed) |

Each effective instant is midnight of the effective date in the jurisdiction's
own time zone, written in UTC (California and New York in winter time, Brussels
in summer time), so an incident discovered late on the previous local day is not
counted under a rule that was not yet in effect, and one discovered in the first
hours of the local day is. Clocks run under every profile and category any
revision of the incident named: an amendment can add a clock, never remove one.

## Seeded report samples

```
tine safety compliance sample commit --id S --size 20 --population TEXT --runs LIST --key-file KEY --seed-out FILE
tine safety compliance sample draw --id S --seed FILE --runs LIST [--output FILE]
tine safety compliance sample verify DOC [--runs LIST]
```

`commit` writes a fresh 32-byte seed to FILE (never overwriting one) and signs
only its SHA-256, with the SHA-256 of the population LIST, under `opentine.report-sample-commit/1`, held as
`report-sample:<id>`; one seed per sample, so it cannot be re-rolled. `draw`
reveals the seed and refuses any population but the committed one: each run id of the population (one per line) is ranked by
`SHA-256(seed || 0x00 || id)` and the K lowest are the sample.
`verify` recomputes everything offline and exits 4 when the document is not the
sample its commitment fixes: an edited selection, another seed, another size,
a missing notice, or a population other than the committed one (with `--runs`,
also checked against an independently produced listing).

## In compliance profiles

`tine safety compliance check --repo` reads two facts from these records:
`incident.records` (incident records are held and every chain verifies) and
`report.sample` (a sample commitment verifies). An all-`evidenced` report says
the records exist and verify; it never says a system is safe.
