# The format freeze

*0.50.0 freeze candidate. ROADMAP 1.0 criterion 2: "The formats are frozen, and
the Python, TS and pyz implementations pass the same vectors."*

0.48.0 was the freeze cutoff ([SPEC 5.5](SPEC.md#s-5.5)): it is the last release
before 1.0 that may add an object kind or a wire format. 0.49 and 0.50 fix,
test and document. This page is the frozen list, with the SPEC section that
defines each entry, and the result of the 0.50 freeze review.

Frozen means: a later 1.x release may **add** an optional field where the format
allows one ([SPEC 5.2](SPEC.md)), a new reader, or a new stored form that is
reversible and checked against the oid on read (ROADMAP §2 invariant 2). It may
not change the bytes an existing kind is signed, hashed or framed over, and
every format below stays readable for ever (ROADMAP §2 invariant 1). A writer
default changes only after the deprecation window in ROADMAP §2.

The machine-checked inventory is `tests/freeze_inventory.py`;
`tests/test_freeze_cutoff.py` enumerates kinds from SPEC headings,
`docs/schemas/` and the vector families and fails on any the inventory does
not list. `tests/test_parity.py` checks this page names every entry.

## Object kinds and signed documents

Every kind below has a conformance vector family that the reference (Python),
the TS verifier (`ts/verifier`) and the built `tine-verify.pyz` answer case by
case.

| Kind | SPEC | Names | Families |
|---|---|---|---|
| canonical JSON | 0.2, 0.3 | v3 (JCS), v2 | 01-selftest, 02-canon-v3, 03-canon-v2, 04-divergence, 09-canon-v4 |
| text and shape | 0.1, 0.5 | -- | 00-text, 05-shape |
| stored objects | 1.5.6, Part 6 | link existence, event metrics, run graph, annotation chain | 15-links, 15b-metrics, 15c-graph, 15d-load |
| v3 objects | 1.5 | `blob`, `event`, `run`, `attestation`, `annotation` | 12-envelope, 13-oid |
| .tine artifact | 3, 9, 10 | `.tine` v1-v5 | 31-artifact-v2, 35-integrity, 51-compat, 54-artifact-v5 |
| signatures | 4, 9.6, 9.7 | `tine-sig/1`, `tine-sig/2`, `tine-sig/3`, `tine-attest/1`, `tine-attest/2` | 42-signing, 47-verdict, 53-sig-v4, 55-sig-pq |
| actions | 4.8 | `tine-actions/1` | 48-actions |
| agent | 4.9 | `opentine-agent/1` | 49-agent |
| delegation | 4.10 | `opentine-delegation/1` | 56-delegation, 76-delegation-revocation |
| fleet | 4.11 | `opentine-fleet/1` | 78-fleet |
| eval verdict | 4.12 | `tine-eval-verdict/1` | 58-eval-verdict |
| redaction report | 4.13 | `opentine.redaction-report` | 60-redaction-report |
| redaction report v2 | 4.13.1 | `opentine-redaction/3` | 62-redaction-report-v2 |
| tombstone | 4.14 | `opentine.tombstone` | 63-tombstone |
| redacted copy | 4.15 | `opentine.redacted-copy` | 64-redacted-copy |
| project | 4.16, 4.17, 4.18 | `opentine.project`, `opentine.mirror-state` | 65-project, 66-mirror-state |
| merge | 4.19 | `opentine.merge` | 68-merge |
| review | 4.20 | `opentine.review`, `opentine.review-gate` | 70-review |
| prompt | 4.21 | `opentine.prompt` | 71-prompt |
| memory | 4.22 | `opentine.memory` | 69-memory |
| forge claim | 4.23 | `opentine.forge-claim` | 72-forge-claim |
| forge check | 4.24 | `opentine.forge-check` | 73-forge-check |
| review finding | 4.25 | `opentine.review-finding` | 74-review-finding |
| OMS model signature | 4.26 | -- | 75-oms |
| transparency log | 8.10 | `opentine-log/1` | 57-tlog |
| keyless signing time | 8.12.1 | -- | 77-keyless-tsa |
| webhook | 8.13 | `tine-webhook/1` | 59-webhook |
| hook | 8.16 | `opentine-hook/1` | 67-hook |
| admission VSA | 8.17 | -- | 61-vsa |
| verify report | 8.1, 8.7 | `tine-verify-report/2` | 79-verify-report |
| custody | 8.4, 8.9 | `tine-custody/1`, `opentine-custody/1` | 80-custody |
| replay predicate | 8.8 | `replay/v1` | 81-replay |
| sealed objects | 11 | `TINEAES6` | 82-sealed6 |
| line attribution | 8.24 | `opentine-line-attribution/1` | 83-line-attribution |
| cost statement | 8.25 | `tine-cost-statement/1` | 84-cost-statement |

## Wire formats

| Format | SPEC |
|---|---|
| Envelope framing (`<canonical header>\n<body>`) and the typed oid `type:sha256:<hex>` | 1.2, 1.3 |
| Signature blocks: the five-key header, HMAC-SHA256, Ed25519, ML-DSA-65 and the composite | 4.1, 4.2, 4.6, 9.6 |
| DSSE / in-toto statements (`replay/v1`, admission VSAs, keyless bundles) | 8.8, 8.12, 8.17 |
| Transfer packs: TINEPACK3, and TINEPACK4 toward a peer that advertises it | 2.8 |
| TINEPACK6 frame, HEC1 body (`opentine-1` grammar) and its decode reason codes (0.81, E4, opt-in) | 2.8 |
| Transparency log: C2SP tlog-tiles, signed-note checkpoints, `cosignature/v1` | 8.10, 8.11 |
| RFC 3161 timestamp tokens and the `sig:sha256:` binding | 8.6, 8.12.1 |
| Signed webhooks (`tine-webhook/1` header and body) | 8.13 |
| Remote HTTP API v1 and its capabilities | 8.14, 8.15, 8.18, 8.19, 8.22 |
| The agent hook protocol (`opentine-hook/1`) | 8.16 |
| Live tail rows (`tine-tail/1`) on `GET tail` and `tine log -f --json`, cursor `c1.` (0.77): a message format, not an object kind; no new `tine verify` codes | [LIVE.md](LIVE.md) |

## File formats

| Format | SPEC |
|---|---|
| `.tine` v1/v2 artifact and its integrity digest | 3 |
| `.tine` v4 artifact | 9 |
| `.tine` v5 artifact (text blobs) | 10 |
| Repository layout: `config.json`, `objects/`, `refs/`, `logs/` (reflog), `shallow` | 2.1-2.7 |
| Stored-object wrapper `TINEZ1\0` (raw, zlib, zstd; reversible, checked against the oid on read) | 2.3 |
| Local packs `.tpk` (`TINELP1`, `TINELP3`) and transfer packs | 2.8 |
| External blob pointers | 2.10 |
| Remote at-rest sealing `TINEAES6` (`TINEAES1`-`5` stay readable) | 11 |
| Evidence folder (`MANIFEST.sha256`, `custody.jsonl`) and the audit kit | 8.4, 8.4.1 |
| Published JSON Schemas and the `--json` envelope | 12 |

Not frozen: derived indexes. `.tine/query/index.sqlite` (`tine query`, 0.65)
and `.tine/lineage/index/lineage.sqlite` are caches rebuilt from the formats
above; their tables may change in any release, and they add no object kind
and no `tine verify` code (docs/QUERY.md).

## Unreleased: the work of one HEC1 decode

No format, vector or reason code changed. SPEC 2.8 adds the fixed bounds on the JSON tokens
one decode parses and the holes it fills (`limit`), both from the pack's own size, and says
that a cited blob is parsed once. Every published vector keeps its answer.

## 0.99.15: HEC in TypeScript

No object kind, wire format or `tine verify` code is added or changed. The TS
verifier now reads TINEPACK6 (it refused it with `pack.version-unsupported`
since 0.81); a refused HEC1 section is `pack.hec.<code>`, a TS identifier
carrying one of the fourteen frozen HEC reason codes. The SPEC text of the
`legacy_step_id` derivation now states its order and metering, as the 0.81
reader already did it; no pack valid or refused before reads differently.
`tests/vectors/tinepack6/frames.json` adds whole-pack vectors to the existing
family. `tine bundle create --pack-format TINEPACK6` adds a `pack` key to its
JSON report, which has no published schema. The TS verifier now refuses zstd
frames libzstd refuses (a wrong content checksum, more output than declared)
in every zstd path, with the codes it already used (`codec.corrupt`,
`pack.invalid-compression`, `pack.hec.backend`); no frame a writer produces
reads differently.

## 0.99.12: machine interface contract

No object kind, wire format, vector family or `tine verify` code is added or
changed, and `tine-cli-envelope-1` is unchanged. The typed `--json` error object
is published under a new id, `tine-cli-error-1`; its `code` values
(`no_repository` and `refused` are new, both exit 1) and `reason` slugs are
CLI exit statuses and command-level codes, outside the freeze.
The structured `--json` objects of `init`, `clone`, `record`, `fork`,
`resume`, `reset` and `remote` are new ids (`tine-cli-init-1` and so on), so no
published schema was mutated.

## 0.99.11: promotion and provenance guardrails

No object kind, wire format, vector family, schema or `tine verify` code is
added or changed. `mcp.claim-refused`, `promote.protected-ref` and
`promote.oversight-corrupt` are command-level codes. The repository promotion
floor (`.tine/promotion.toml`) is a local config file, not an object kind,
and adds no code; `tine promote --json` gains the optional `evidence` member
under the existing open `tine-cli-promote-1` schema.

## 0.99: verified-results feed and hub

No object kind, wire format, vector family or `tine verify` code was added (an
E13 feed entry format was not granted). A feed is an `opentine-log/1` log
whose entries are existing attestation ids, its checkpoint the log's signed
note and its witnesses existing `cosignature/v1` lines; the snapshot, hub
index and HF/EEE rows are CLI outputs published in `docs/schemas`
(`tine-cli-feed-1`, `tine-cli-feed-ops-1`, `tine-cli-feed-hub-1`). Feed
entries are held under the new never-released prefix `feed:`. `tine feed`,
`tine trust witness feed` and the `tine serve` `feed` route add CLI and remote
surface only; the `feed.*`, `verdict.*`, `witness.*`, `hub.*` and `export.*`
codes are command-level.

## 0.99: hub listings and score exports

No object kind, wire format, vector family or `tine verify` code was added.
Hub listings, reports and delistings are attestations under the claim
conventions `opentine.hub.listing`, `opentine.hub.report` and
`opentine.hub.delist`. They are held under the new never-released prefix
`hub:`. The hub index is a derived document that is rebuilt from feeds. Both
shapes are published in `docs/schemas` (`opentine-hub-record-1`,
`opentine-hub-index-1`). The key-role policy gains two optional roles,
`publisher` and `moderator`. `tine hub` and `tine export
hf-eval-results|eee` add CLI surface only. The `hub.*` and `export.*` codes
are command-level, and the score documents are exports, not formats any
verifier reads.

## 0.98: optimizer adapters and checkpoint snapshots

No object kind, wire format, vector family or `tine verify` code was added.
A checkpoint snapshot is an attestation under the claim convention
`opentine.lineage.snapshot`, filed in the lineage folder; the program DB an
adapter yields (`opentine-program-db/1`) is a shape, not a stored kind. Both
are published in `docs/schemas`. `tine lineage import|snapshot|resume-check`
and the `lineage` plugin kind add CLI and plugin surface only; the `resume.*`
codes are command-level.
## 0.98: optimizer adapters

No object kind, wire format, vector family or `tine verify` code was added.
An optimizer import and a state checkpoint are attestations under the claim
conventions `opentine.lineage.import` and `opentine.lineage.checkpoint`. They
are held under the new never-released prefixes `lineage-import:` and
`lineage-checkpoint:`, and their shapes are published in `docs/schemas`. The
variants and selection an import writes are the existing
`opentine.lineage.variant` and `opentine.lineage.selection` records. `tine
lineage import|checkpoint|resume-check` and the `optimizer` plugin kind add
CLI and plugin surface only; the `lineage.import-*`, `lineage.optimizer-signer`
and `resume.*` codes are command-level.

## 0.97: mixed replay

No object kind, wire format, vector family or `tine verify` code was added, and
`replay/v1` is not reinterpreted: a replay still never mixes. A mixed run is an
ordinary run whose claims follow the conventions `opentine.replay.mixed` (run
metadata), `opentine.replay.served` and `opentine.replay.fault` (step
`tool_info`), published as claim shapes in `docs/schemas`. The new `tine
replay` flags `--serve-recorded`, `--live`, `--inject`, `--seed`,
`--seed-manifest` and `--check-mixed` add CLI surface only; their exit codes
are command-level.


## 0.97: harness A/B records and imported sandbox violations

No object kind, wire format, vector family or `tine verify` code was added.
A harness-sensitivity A/B record is a signed file convention
(`opentine.harness-ab/1`, like an experiment manifest); imported sandbox
violations and their imports are attestations under the claim conventions
`opentine.sandbox-violation/1` and `opentine.sandbox-violation-import/1`, held
under the existing never-released prefix `containment:`. All three are
published as shapes in `docs/schemas`. `tine study experiment ab` and `tine
containment import-violations|violations` add CLI surface only; the
`experiment.ab-*` and `containment.violation-*` codes are command-level.

## 0.96: safety cases, thresholds and continue decisions

No object kind, wire format, vector family or `tine verify` code was added.
Safety cases, threshold registry entries, threshold determinations and continue
decisions are attestations under the claim conventions
`opentine.safety-case/1`, `opentine.threshold/1`,
`opentine.threshold-determination/1` and `opentine.continue-decision/1`
(published as claim shapes in `docs/schemas`), held under the new
never-released hold prefix `governance:`. The trust bundle gains the optional
section `governance` (`{version: 1, k: N}`). The `tine safety case
create|verify|list|continue|decisions` and `tine safety threshold add|determine|list`
verbs add CLI surface only; `case.signer`, `threshold.signer`,
`threshold.entry`, `continue.approver`, `continue.self-approval`,
`continue.binding`, `continue.stale`, `continue.duplicate` and
`promote.continue-decision` are command-level codes.
## 0.96: incident records, report samples and governance profiles

No object kind, wire format, vector family or `tine verify` code was added.
Incident records and report-sample seed commitments are attestations under the
claim conventions `opentine.incident/1` and `opentine.report-sample-commit/1`
(published as claim shapes in `docs/schemas`); incident deadline rules are a
data file convention (`opentine-incident-rules/1`, shipped in
`opentine/data/incident-rules`) and a drawn sample is a document convention
(`opentine.report-sample`). Both records are held under the never-released
prefixes `incident:` and `report-sample:`. The compliance profiles
`gpai-cop-ss`, `iso-42001` and `nist-ai-600-1` are data; the profile format is
unchanged apart from the two facts `incident.records` and `report.sample`. The
`tine incident record|amend|status|list|rules` and `tine safety compliance sample
commit|draw|verify` verbs add CLI surface only; their exit codes are
command-level.

## 0.95: standard exports

No object kind, wire format, vector family or `tine verify` code was added.
SLSA provenance v1, in-toto test-result and simple verification result
statements are exports written for other tools, listed in docs/EXPORTS.md, not
OpenTine formats; `tine verify` does not read them. Upstream provenance pins are
attestations under the claim convention `opentine.upstream-pin/1` (published as
a claim shape in `docs/schemas`). The trust bundle's `data` section gains the
optional flag `upstream_provenance`. The `tine export slsa|test-result|svr|upstream`
verbs (and their `tine export ...` spellings) add CLI surface only; their
`slsa.*`, `upstream.*`, `test-result.*`, `svr.*` and `export.*` codes are
command-level codes.

No object kind, wire format, vector family or `tine verify` code was added, and
SPEC 4.26 is unchanged: `tine verify` still refuses certificate OMS bundles.
OMS bundles and CycloneDX 1.7 documents are exports in foreign formats, listed
in docs/EXPORTS.md. The new `tine export oms sign|verify` command (also `tine
oms`) and `tine bom export --cdx-version` add CLI surface only; `oms-cert.*`
are command-level codes.

## 0.94: issue records, feedback and issue citations

No object kind, wire format, vector family or `tine verify` code was added.
Issue records, feedback and issue citations are attestations under the claim
conventions `opentine.issue/1`, `opentine.feedback/1` and
`opentine.lineage-addresses/1` (published as claim shapes in `docs/schemas`);
the `opentine.lineage.variant` claim is unchanged. The trust bundle's `data`
section gains the optional flag `issue_disjoint`; serve tokens gain the role
`feedback` and the tenant route `POST feedback`. The `tine issue
record|list|sweep` and `tine feedback add|import|list` verbs and `lineage record
--addresses` add CLI surface only; `promote.eval-overlaps-issue`,
`feedback.duplicate`, `feedback.role` and `feedback.self` are command-level codes.

## 0.93: evaluation-awareness probes and the reasoning-trace claim

No object kind, wire format, vector family or `tine verify` code was added.
Awareness commitments, reveals and reports and the reasoning-trace claim are
attestations under the claim conventions `opentine.awareness-commit/1`,
`opentine.awareness-reveal/1`, `opentine.awareness-report/1` and
`opentine.cot-in-objective/1` (published as claim shapes in `docs/schemas`).
The trust bundle's `data` section gains the optional flag `cot_claim`. The
`tine dataset awareness-add|awareness-reveal|awareness-report|awareness-series|cot-claim`
verbs add CLI surface only; `awareness.*` and `dataset.cot-*` (`promote.dataset.cot-*`
under `tine promote`) are command-level codes.

## 0.92: selection records, bisect, dataset lineage and contradiction probes

No object kind, wire format, vector family or `tine verify` code was added.
Selection records are attestations under the claim convention
`opentine.lineage.selection` (published as the claim shape
`opentine-lineage-selection-1`). The lineage variant claim accepts three more
artifact names (`selector`, `meta_prompt`, `reward_fn`); the key-role policy
gains the optional `selector` role. `tine lineage select|bisect` add CLI
surface only; `promote.selection-*`, `lineage-bisect.*` and
`advisory:selection.rule-changed` are command-level codes.

Dataset taints, derivations and audits, and probe commitments, reveals and
reports are attestations under the claim conventions
`opentine.dataset-taint/1`, `opentine.dataset-derivation/1`,
`opentine.dataset-audit/1`, `opentine.probe-commit/1`,
`opentine.probe-reveal/1` and `opentine.probe-report/1` (published as claim
shapes in `docs/schemas`). `opentine.ingest-segment/1` gains the optional
`conditions` claim field. The trust bundle gains the optional section `data`
(`tine trust bundle create --data FILE`).
The `tine dataset taint|derive|status|audit|probe-add|probe-reveal|probe-report`
verbs, `tine ingest seal --reward-fn|--verifier|--env-conditions` and `tine
promote --training-data` add CLI surface only; `dataset.*`, `probe.*` and
`promote.probe-*`/`promote.dataset.*` are command-level codes.

## 0.91: tripwires and custody quorum

No object kind, wire format, vector family or `tine verify` code was added.
Tripwire registry versions, trips, custody approvals and revocations are
attestations under the claim conventions `opentine.tripwire-registry/1`,
`opentine.tripwire-trip/1`, `opentine.custody-approval/1` and
`opentine.custody-revocation/1` (published as claim shapes in
`docs/schemas`). The trust bundle gains the optional sections `tripwires` and
`custody`, and the key-role policy the optional `custodian` role. The new
`tine safety tripwire` command, the `custody approve|revoke|approvals` verbs and
`tine safety interp export --requester-key` add CLI surface only; `tripwire.*`,
`custody.quorum` and `custody-copy-unapproved` are command-level codes.

## 0.90: role tokens

No object kind, wire format, vector family, `docs/schemas` object schema or
`tine verify` code was added. Role tokens are optional `role` and `agent` keys
on the unsigned HTTP admin shapes `TokenRecord`, `TokenRequest` and
`MintedToken`, and on the CLI output `tine-cli-serve-token-1`.
`scoped_tokens.roles` is an added optional capability key, and the
`token.self-approval` refusal code is HTTP level. The new `--role` and `--agent`
flags extend the existing `tine serve token mint` command.

## 0.81: TINEPACK6 (E4, granted 2026-11-18)

One wire format was added: TINEPACK6 (SPEC 2.8), a Hash-Elision Coding
transfer pack, its frame, the HEC1 body for grammar `opentine-1` and the
fourteen decode reason codes as normative text, with decode vectors in
`tests/vectors/tinepack6`. It is opt-in everywhere: listed in `pack_formats`
only with `OPENTINE_TINEPACK6=1`, written into bundles only with
`tine bundle create --pack-format TINEPACK6` (a new value of an existing flag;
the default stays TINEPACK3). No object kind, signed document, `docs/schemas`
schema or `tine verify` code was added; pack-decode reasons are transport
level. The TS verifier refuses TINEPACK6 with `pack.version-unsupported`, an
existing code. Thin packs (`HECS`, E5) are not part of this addition.

## 0.52: scoped tokens, CI OIDC exchange and quotas

No object kind, wire format, vector family or `docs/schemas` object schema was
added, and no closed or signed schema changed. Scoped API tokens, the CI OIDC
exchange and quotas (SPEC 8.27) are unsigned HTTP admin shapes in
`docs/api/openapi-v1.yaml` (`Limits`, `AuthMethods`, `Usage`, `TokenRecord`,
`TokenList`, `TokenRequest`, `MintedToken`, `OidcExchange`, `IssuedToken`);
`GET /v1/capabilities` gains only the optional keys `scoped_tokens`, `limits`
and `oidc_exchange`, emitted when served (SPEC 5.2). Only the CLI output schema
`tine-cli-serve-token-1` (`tine serve token --json`) was added.

## 0.51: codec-3 vectors and trust bundles

The owner's sign-off on the pyz storage-family exclusion (2026-11-13) is
recorded under "Rulings after the freeze (0.51)" below.

`29-localpack` gained three cases (no new family, kind or format): codec 3,
the zstd-with-dictionary stored form of 0.50 (SPEC 2.3), which the TS verifier
now decodes (`ts/verifier/src/zstddict.ts`). They carry `requires: ["zlib",
"zstd"]`. The suite is 61 families and 1166 cases; the TS verifier answers
1152, the 14 writer-side cases aside.

Browser trust bundles (SPEC 8.26, `tine trust bundle create|verify`) are a
profile, not a kind: a C2SP signed note (the checkpoint format of 8.10) over
canonical JSON that carries only existing documents, a trust policy's portable
fields, an `opentine-witness-network/1` registry, signed-note log keys and
`opentine.admission-policy` documents. Only the CLI output schema
`tine-cli-trust-bundle-1` was added.

## The 0.50 freeze review

**Result: no disagreement and no unanswered case on the pinned suite, with
one scoped exclusion.** Criterion 2 is not declared met here: the pyz does not
answer the eight repository storage families below (by design), so "the same
vectors" holds for every family except those, and accepting that reading is a
decision for the release owner. The CI `parity` job has not yet run on a pushed
commit; until it is green there, the numbers below are from a local run. On the
61 families and 1163 cases of `docs/conformance` (MANIFEST totals),
`scripts/check_parity.py` reports:

| Implementation | Cases answered and agreeing | Not answered, by design |
|---|---|---|
| Python reference | 1163 / 1163 | -- |
| TS verifier | 1149 / 1149 | 14 writer-side redaction cases (`object.put`, `redact.*`, `attest.sign`): a verifier never writes |
| `tine-verify.pyz` | every reader and verifier case outside the repository storage families (990 at this census) | writer-profile cases, and the storage families 16-bounds, 22-layout, 24-refs, 26-reflog, 27-shallow, 28-pack, 29-localpack, 99-repair |

The pyz reads exported files and never opens a repository, so refs, reflogs,
shallow files, the repository config and packs are outside it; the reference
and the TS verifier answer those families. Every other family is answered by
the pyz case by case from the built archive.

What the review changed (no kind and no format was added):

- The freeze-audit allow-lists in `tests/freeze_inventory.py` are empty:
  `PYZ_FILE_LEVEL` (families 31, 35, 42, 47 and 51, previously checked by the
  pyz only as whole files), `PYZ_OP_GAPS` (`text.validate`, `artifact.parse`,
  `integrity.digest`, `integrity.verify`, `sig.message`, `sig.verify`,
  `object.load`) and `DEFERRED` (six kinds without vectors). The 16 families
  that reached the pyz only through a named test are now answered by
  `_pyz/_conform` case by case. The stored-object families 15-15d left the
  storage list.
- Families 79-84 add vectors for the six kinds that predated the cutoff without
  any: `tine-verify-report/2`, `tine-custody/1` (and the `opentine-custody/1`
  log records of 8.9), `replay/v1`, `TINEAES6`, `opentine-line-attribution/1`
  and `tine-cost-statement/1`. SPEC 8.24 and 8.25 now document the last two.
- `scripts/check_parity.py` and the CI job `parity` fail on any disagreement or
  any unanswered case between the three implementations.
- 0.53: `scripts/check_parity.py --reasons` (also run by the `parity` job)
  fails on any refusal of a pinned reject case that names no reason code, or
  names one outside the pinned code's alias group, in any of the three. The
  pyz names the code of a refusal raised by a module it vendors verbatim
  (`kernel`, `_agent_identity`) through `_pyz/_reasons.py`, without changing
  that module; the browser verifier refuses a wrapped file with the CLI's
  reason text and carries its code as `integrity.code`.

What the vectors do not cover, recorded rather than hidden:

- **RFC 3161 tokens inside a verify report** (`signature_timestamps`): checking
  them needs the operator's TSA roots, so family 79 pins reports without
  tokens, and the pyz and TS ops refuse a report that carries them
  (`verify-report.timestamps-unsupported`) instead of ignoring them. Token
  verification is covered by family 77 and the 8.6 tests.
- **`TINEAES6` decryption**: family 82 pins the header; opening a sealed object
  needs a tenant key no verifier of exported files holds, and XAES-256-GCM is
  covered by its own known-answer tests.
- **RFC 3161 tokens inside custody records** (`action: "timestamp"`): the
  `custody.chain` op checks the hash chain and each record's signature, which
  binds the token bytes, but does not verify the token (that needs TSA roots)
  and reports no signing time from it. `tine custody verify` checks the tokens.
- **Reason codes**: a refusal is compared by reason code only when the
  implementation names one (the TS verifier always does; the reference and the
  pyz mostly raise uncoded errors, see `tests/conformance/reasons.py`). A
  programming error (`KeyError`, `TypeError` and the like) never counts as a
  refusal.
- **Line attribution against git**: family 83 gives the commit's added lines as
  input; reading them from git is the CLI's job, not the format's.
- **Cost statements against a run**: family 84 gives the statement the run
  yields as input; recomputing it from a run is covered by the cost tests.

The other 1.0 criteria are not decided here: the third-party audit (1), 30
days of green nightly stress (5) and the compression bench (6) are tracked in
ROADMAP 0.50.0.

## Rulings after the freeze (0.51)

### Predicates and claim schemas inside frozen envelopes

**Adopted by the owner on 2026-11-13 (decision D1), as an explicit
relaxation of the strict reading, not a clarification.** Without this
ruling a new in-toto `predicateType`, or a new claim schema with its own
vectors, counts as a new wire format.

> A new in-toto `predicateType` or `attestation.claim` schema carried inside
> an existing frozen envelope (`attestation` SPEC §1.5.4, DSSE/`tine-attest/2`)
> may be added before 1.0 only if:
>
> - (a) envelope bytes, framing, hashing and signature algorithms are
>   unchanged, so no new signature scheme is allowed;
> - (b) Python, TS and pyz verifiers that do not know it report `unchecked:`
>   and never `pass` or `fail`, and a vector proves this in the **existing**
>   attestation family;
> - (c) its vectors live in an existing vector family, with no new family and
>   no new `docs/schemas` file;
> - (d) it is listed by name in FREEZE.md and in `KINDS` under its envelope's
>   entry, with full Python, TS and pyz conformance;
> - (e) the owner signs off each one by name.

What the ruling does not do: it adds no new escape list to
`tests/freeze_inventory.py`, and it does not cover new signature algorithms
(WebAuthn, for example), new bound forms (RFC 4998) or new object kinds.
Those wait for 1.x.

**Granted predicates: none.**

Each grant is recorded here by name, with its date and release. The
candidates on the 0.51-0.60 plan (ROADMAP §12) are E1
`https://opentine.dev/hardware-key/v1` (decided at 0.56, and only with this
ruling in force), and E2 `https://opentine.dev/promotion/v1` and E3 the
`memory-provenance` claim schema (decided at the end of 0.55). Each has a
frozen-safe form that ships if it is refused.

How condition (b) stands in 0.51: no verify path reads `attestation.claim`
to reach a verdict. The reference, the pyz and the TS verifier check the
envelope's signature and give the claim no verdict at all, so no claim can
`pass` or `fail`. The rule that the first granted predicate's checker must
follow is in one helper per implementation: the reference
(`opentine/_claim_status.py`), the pyz (`opentine/_pyz/_claim.py`) and the TS
verifier (`ts/verifier/src/claim.ts`, exported as `claimStatus`). Each helper
returns `unchecked` (`claim.unknown-predicate`, or `claim.unnamed`) for any
claim with no granted checker. No `verify` report shows that status yet:
wiring it into the reports and the `--json` output schemas comes with the
first grant. With no predicate granted there is no vector to add, so
`tests/test_unknown_claim.py` and `ts/verifier/test/claim.test.ts` test
the helpers and the unchanged envelope check over the shared fixture
`tests/data/unknown_claim_attestation.json`. The fixture holds a
`tine-attest/1` and a `tine-attest/2` attestation that name an ungranted
predicate. The first granted predicate brings its own `unchecked` case into
the existing attestation family under condition (b).

### Merge-approval nonces and expiry (0.52)

**Read under the claim-schema ruling above: local queue state, 1.x for a
signed form.** The 0.51-0.60 plan proposed carrying a merge approval's queue
id, nonce and expiry as a plain JSON claim in an existing `attestation` over
the approval, which `tine merge-queue land` would require. That claim has a
fixed shape that `land` reads to reach a verdict, so it is an
`attestation.claim` schema in the ruling's sense: it would need its own
`unchecked` vector (condition b), a `KINDS` entry (d) and the owner's sign-off
by name (e), and none is granted. `opentine-merge-approval-1` stays closed and
unchanged; the queue id, nonce and expiry are kept in the queue's own
`coord/merge-queue/<id>` record (`tickets`, SPEC 4.19), which is local state,
not a wire format, and adds no object kind, schema file or vector family. A
signed binding of nonce and expiry to the approval is a 1.x item.

### The pyz storage-family exclusion

**Signed off by the owner on 2026-11-13.** Criterion 2 ("the Python, TS and
pyz implementations pass the same vectors") is read as excluding, for the pyz
only, the repository storage families 16-bounds, 22-layout, 24-refs,
26-reflog, 27-shallow, 28-pack, 29-localpack and 99-repair (`STORAGE` in
`tests/freeze_inventory.py`). The pyz reads exported files and never opens a
repository; the reference and the TS verifier answer those families. The list
may only shrink.

### RFC 4998 evidence records

**Deferred to 1.1 (decision D2, 2026-11-13).** No RFC 4998 bound form is added
before 1.0: it would be a new bound form and would reopen the freeze while the
audit is reading it. The caveat on long-term timestamp renewal before 1.1,
which every compliance profile under `docs/compliance/` repeats word for word:

> up to 16 root-bound tokens; not a hash-tree renewal; does not survive a SHA-256 break.
