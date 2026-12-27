# Standard exports

OpenTine records stay in OpenTine formats. For tools that read the in-toto and
SLSA ecosystem, `tine export` (since 0.95) writes signed statements in those
formats from what the repository already records. They are **exports**: other
tools read them, `tine verify` never does, and they add no object kind, wire
format or `tine verify` code (docs/FREEZE.md). Every refusal below is a
command-level code.

Every export is one in-toto Statement v1 in a DSSE envelope (payload type
`application/vnd.in-toto+json`), signed with one Ed25519 key, written as one
canonical JSON line to `--output` or to stdout (byte-exact: the same bytes
`--output` writes). The signature's `keyid` is the key's `did:key`. Nothing in
a statement comes from a clock or from the installed version, so the same
inputs give the same statement, and `--verify FILE` recomputes it from the
inputs named on the command line and compares bytes (`export.mismatch` when
they differ). An envelope with no signature is `export.unsigned`, more than one
signature or a non-statement payload `export.malformed`, and a signature that
does not verify `export.bad-signature`.

`tine export slsa|test-result|svr|upstream ...` is a spelling of `tine export
...` (a file named `slsa` in the working directory keeps its old meaning).

## SLSA provenance v1

```
tine export slsa run.tine --key-file runner.key --eval evals/main --harness-manifest scaffold.json
tine export slsa sha256:<variant> --key-file runner.key --output variant.intoto.jsonl
tine export slsa sha256:<variant> --verify variant.intoto.jsonl
```

The predicate is `https://slsa.dev/provenance/v1`.

| Field | Value |
| --- | --- |
| `subject` | a run: its id and the integrity digest `tine verify` prints; a variant: its `sha256:` id |
| `buildDefinition.buildType` | `https://opentine.dev/slsa/run/v1` or `https://opentine.dev/slsa/variant/v1` |
| `buildDefinition.externalParameters` | `{"run": ID}`, or `{"variant", "artifacts", "mutation_run"}` from the lineage record |
| `buildDefinition.resolvedDependencies` | resource descriptors, sorted and de-duplicated: `parent` (the forked-from run, or each parent variant), `mutation`, `artifact`, `eval` (digest of its `verdicts.jsonl`), `dataset` (with its digest), `grader` (`scorer@scorer_version` of each verdict), `judge` (the judge run), `grader-pin` (`scorer.json`, `judge.json`), `harness` (`--harness-manifest`), `upstream-<role>` (`--upstream-pin`), and the decision, policy, selector and loop a lineage record cites |
| `runDetails.builder.id` | `https://opentine.dev/builder/runner/sha256:<fingerprint>` of the signing key |
| `runDetails.metadata.invocationId` | the run id, or the variant's mutation run |

The signing key must be a `runner` key in the owner-signed trust bundle
(docs/EVALS-PROMOTION.md): an unpinned role, or a key the bundle does not name
as runner, is `slsa.builder-unpinned`; an `optimizer` key is
`slsa.builder-optimizer`, even when it is also named runner. `--verify`
requires the builder id to name the key that signed (`slsa.builder-mismatch`
otherwise: a statement re-signed by another key, even another runner, is
refused) and checks the runner pin again.

A dependency is listed only after it checks. An eval whose verdicts do not all
verify is `slsa.eval-unverified`; one whose verdicts score another run than the
subject (a run's id, file name or `run:sha256:` content digest; a variant's
mutation run) is `slsa.eval-mismatch`; with eval signers pinned, one signed by a
key that is not an allowed eval signer, or by an optimizer key, is
`slsa.eval-untrusted`. For a variant, the lineage record must be
signed by its signer (`slsa.variant-unsigned`; `slsa.variant-unknown` when
there is none), and every eval file and cited decision kept in the lineage
folder must hash to what the record signs (`slsa.evidence-mismatch`), and the
whole ancestry must pass `tine lineage check` with the repository's eval-signer
trust, taint and memory-quarantine findings (`slsa.lineage-invalid`: a dropped
parent record, an untrusted verdict signer or a tainted ancestor). A run
artifact that fails integrity is `slsa.subject-invalid`.

## Upstream provenance at pin time

A grader, harness or scorer built elsewhere may ship SLSA provenance.

```
tine export upstream --role grader --subject grader.py --provenance grader.intoto.json --policy upstream-policy.json --key-file scorer.key
tine export upstream --list
```

The provenance is a DSSE envelope, or a Sigstore bundle whose `dsseEnvelope`
holds one, with an in-toto Statement v1 or v0.1 and a SLSA provenance v1 or
v0.2 predicate. The owner policy is a JSON file:

```json
{"version": 1, "builder_ids": ["https://ci.example/builders/generic@v2"],
 "source_repos": ["https://git.example/team/grader"],
 "trusted_keys": ["-----BEGIN PUBLIC KEY-----\n...", "<64 hex Ed25519 key>"]}
```

All three lists are required and non-empty (`upstream.policy-invalid`
otherwise). The check runs offline, in this order:

| Code | Meaning |
| --- | --- |
| `upstream.unsigned` | the envelope carries no signature |
| `upstream.untrusted` | no signature verifies under a trusted key (Ed25519, or ECDSA P-256/P-384 in PEM). A bundle that carries only a certificate names no key this check trusts and lands here |
| `upstream.malformed` | not an in-toto SLSA provenance statement |
| `upstream.digest-mismatch` | no subject's sha256 is the pinned file's |
| `upstream.builder` | the builder id is not one the policy names |
| `upstream.source-repo` | no source repository the policy names (SLSA v1: `externalParameters.workflow.repository`, `source` or `repository`, or, only when none is declared, the first resolved dependency's `uri`; v0.2: `invocation.configSource.uri`; compared without scheme, `git+`, ref or `.git`) |
| `upstream.missing` | no provenance or no policy was given |

The outcome is signed as an attestation whose claim follows
`opentine.upstream-pin/1` (schema `docs/schemas/opentine-upstream-pin-1.schema.json`)
and held under `custody:provenance:upstream:ROLE:SHA256`, which `tine repo hold
release` refuses. The check is **required** under `--profile rsi` or the trust
bundle's pinned `data.upstream_provenance` rule (a pinned owner whose bundle
does not verify turns it on): any finding then refuses and nothing is recorded.
Otherwise a finding is printed as `advisory:CODE`, never blocks (owner decision
D12) and the pin is recorded with `status: "unverified"`.

`tine export slsa --upstream-pin ID` lists a pin as a resolved dependency only
when it is signed by its signer, `verified`, and its signer holds a pinned
`runner`, `scorer` or `policy` role and is not an `optimizer` key
(`slsa.upstream-unverified` otherwise).

## in-toto test-result

```
tine export test-result evals/main --key-file scorer.key --output main.test-result.jsonl
tine export test-result evals/main --verify main.test-result.jsonl
```

The predicate is `https://in-toto.io/attestation/test-result/v0.1`, from one
eval folder. Each dataset item is a test. `passedTests` lists only items whose
verdict verifies and passed; `failedTests` lists items that failed and every
verdict line that does not verify, names another eval id than its pinned fields
give, or repeats an item (as `line:N`). A verdict counts as a pass only when its
signer is a pinned eval signer (an owner-pinned `scorer` key or the promotion
policy's `eval_signers`) and not an `optimizer` key; any other is listed as
`untrusted:ITEM`, and with no pinned eval signers nothing passes. `result` is
`PASSED` only when every verdict verifies, is trusted and passes, otherwise
`FAILED`: a forged, edited or self-signed verdict never reads as a pass. `configuration` holds the eval (by its
`verdicts.jsonl` digest), the datasets and the grader pins; `subject` is the
eval id and every scored `run:sha256:` run. A folder with no single verifying
eval is `test-result.no-eval`.

## Simple verification result (SVR)

```
tine export svr promotions/prod/decision.json --eval evals/main --key-file policy.key
```

The predicate is `https://in-toto.io/attestation/svr/v0.1`, about the candidate
of a signed `opentine.promotion-decision/1`. The decision must verify under the
key its `signer` names (`svr.decision-invalid` otherwise), that key must not be a
pinned `optimizer` key (`svr.decision-untrusted`), and it must record a promotion
(`svr.not-promoted` for a revert). `properties` holds
`opentine.promoted:labels/LABEL`; each `--eval` must be an eval the decision
cites with the same verdicts digest (`svr.eval-mismatch`) and adds
`opentine.eval-passed:ID` only when every verdict in it verifies and passes,
else `opentine.eval-cited:ID`. `timeVerified` is the decision's signing time and
`verifier.id` names the exporting key.

For test-result and SVR, `--verify` trusts the signer only when it is
`--pin`-ned or a pinned `scorer` or `policy` key, and never when it is a pinned
`optimizer` key, even `--pin`-ned (`export.untrusted` otherwise).

## Output

`--json` prints `tine-cli-exports/1` (`docs/schemas/tine-cli-exports-1.schema.json`):
the signer, predicate type, subject and the output path or envelope line; for
`--verify` the signer and subject; for `upstream` the record id, the pin claim
and any advisories, or with `--list` every pin record in the object store, held
or not.

## OMS model signatures and CycloneDX

OpenTine writes some documents in formats that other tools define. They are
exports: files for other readers. None is an OpenTine object kind, a wire
format under the freeze (docs/FREEZE.md), or an input to `tine verify`.
Their codes belong to the command that writes or checks them.

| Export | Command | Format | Read back by |
| --- | --- | --- | --- |
| OMS model signature (key) | `tine export oms sign` | OpenSSF Model Signing v1.0 Sigstore bundle, ECDSA P-256 | `tine verify --model-signature` (SPEC 4.26) |
| OMS model signature (certificate) | made by other tools | the same bundle with a signing certificate and log entries | `tine export oms verify` only |
| AI-BOM | `tine bom export --format cyclonedx` | CycloneDX 1.7 (1.6 with `--cdx-version 1.6`) | external readers (docs/AIBOM.md) |

### OMS model signing: `tine export oms sign`

```text
tine export oms sign MODEL --key-file PEM [--output FILE] [--ignore PATH]... [--name NAME]
    [--force] [--json]
```

`MODEL` is a model directory (or one file). `--key-file` is an ECDSA P-256 private
key in PEM (PKCS#8 or SEC1; an encrypted PKCS#8 key asks for its passphrase as
other key commands do). The bundle goes to `--output`, by default `MODEL.oms.json`
beside the model, and an existing file is replaced only with `--force`.

The manifest is the OMS `files` serialization:

- one resource `{name, algorithm: "sha256", digest}` per regular file, named by
  its POSIX path relative to the model, in strict name order;
- the subject digest is SHA-256 over the raw resource digests in that order;
- a symlink anywhere under the model is refused, and nothing is written;
- nothing is left out silently: each `--ignore PATH` (relative, inside the
  model, no `.` or `..` parts) is recorded in `ignore_paths`, and an `--output`
  inside the model directory is added to that list by name;
- the payload is canonical JSON, so the same files and ignore list give the
  same payload bytes.

The DSSE signature is ECDSA P-256 over the pre-authentication encoding. Before
the bundle is written it is verified against the signing key and the directory,
and `used_key_fingerprint` (`sha256:` of the 65-byte public point) names the key
that signed. `tine verify RUN --model-signature BUNDLE --model MODEL
--model-pubkey PUB.pem` checks it as an assurance factor.

`--json` prints `tine-cli-oms/1`: `out`, `sha256` of the bundle, `model`,
`root_digest`, `files`, `ignore_paths`, `used_key_fingerprint` and
`payload_sha256`.

### Certificate OMS verification: `tine export oms verify`

```text
tine export oms verify BUNDLE --model PATH --trusted-root FILE --cert-oidc-issuer URL --cert-identity SAN [--now TIME] [--json]
tine export oms verify BUNDLE --model PATH --fulcio-root PEM --rekor-key PEM --cert-oidc-issuer URL --cert-identity-regexp RE [--json]
```

`tine verify` keeps refusing certificate OMS bundles (`oms.unsupported`, SPEC
4.26), and this command never changes a `tine verify` result. It checks a
certificate bundle offline, from the trust material given; nothing is fetched.
`--trusted-root` and the key files cannot be combined. The identity policy is
required: the exact OIDC issuer and either the exact identity or a pattern that
must match a whole SAN. `--now` is the clock (default: the current time).

The checks run in order and stop at the first failure:

| Code | Check |
| --- | --- |
| `oms-cert.not-certificate` | the bundle carries a signing certificate |
| `oms-cert.receipt` | a log entry verifies under the log key: signed entry timestamp, inclusion proof to the signed tree head, logged body equal to this envelope and certificate key; its integrated time is not later than the clock |
| `oms-cert.signature` | the DSSE signature verifies under the certificate key |
| `oms-cert.chain` | the certificate is code-signing and chains, signature by signature, through bundled intermediates to a supplied self-signed root (with a trusted root: a CA valid at the integrated time, and an SCT when the root lists CT logs) |
| `oms-cert.window` | every certificate on the path is valid at the integrated time |
| `oms-cert.identity` | the certificate's issuer and a SAN match the policy |
| `oms-cert.unordered` | the signed resources are in strict name order |
| `oms-cert.root-mismatch` | the subject digest is the digest of the resources |
| `oms-cert.missing-file`, `oms-cert.extra-file`, `oms-cert.digest-mismatch`, `oms-cert.unsupported` | the model matches the manifest exactly: no file missing, added or changed, and no symlink; only the signed `ignore_paths` leave a file out (the bundle file itself is not skipped unless they name it) |

`oms-cert.malformed` is a bundle or payload that cannot be read. The exit status
is 0 for `oms-cert.verified`, 1 for any failed check and 2 for a usage error.
`--json` prints `tine-cli-oms/1` with the code and reason, and on success the
model, root digest, file count, signed `ignore_paths`, issuer and SANs, integrated time, log index and
the clock used (`verified_at`).

No Sigstore client library is needed: the checks reuse the offline keyless
verifier (docs/KEYLESS.md) on the `cryptography` package OpenTine already
depends on. The tests use a throwaway CA and log; nothing reaches the network.

### CycloneDX 1.7 citations

`tine bom export --format cyclonedx` writes CycloneDX 1.7. The document adds
`citations`: one per model or data component whose OpenTine record carries a
signing time. Each points at the component, is attributed to the `opentine`
tool (`bom-ref` `tool:opentine`), takes the record's signing time as its
`timestamp`, and names the record in its `note` (the lineage variant record and
mutation run, or the dataset version record digest and its signer).
`--cdx-version 1.6` writes the earlier 1.6 document without citations. Both
validate against the official schemas pinned in `tests/data/aibom`
(docs/AIBOM.md).

## Score exports linked to verifiable evals

```
tine export hf-eval-results --model NAME --eval DIR [--eval DIR]... [--claim EVAL=SCORE]... [--output FILE] --repo PATH
tine export eee --model NAME --eval DIR [--eval DIR]... [--claim EVAL=SCORE]... [--output FILE] --repo PATH
tine export hf-eval-results|eee --verify FILE --eval DIR... --repo PATH
```

Since 0.99, these two commands write a results document for one model, with
one result per eval folder. They are unsigned JSON: sorted keys, two-space
indent, one trailing newline, the same bytes on stdout and in `--output`.
Each score is the pass rate of the folder's verdicts (passed items divided by
items, at most six decimal places, rounded half to even). Each score carries a
`verifiable_bundle` link with three fields:

- `bundle`: the eval id;
- `digest`: the `sha256` of `verdicts.jsonl`;
- `how_to_verify`: the commands that check the eval offline.

A score is written only when the folder supports it. Every verdict line must
verify, the folder must hold exactly one eval, and every signer must be a
pinned eval signer that is not an optimizer key. Otherwise the command
refuses with `export.unsupported-score` and writes nothing. It also refuses
with that code when no eval signer is pinned, when the same eval is given
twice, or when a `--claim EVAL=SCORE` differs from the recomputed score.

`--verify FILE` checks a written document against the `--eval` folders:

| Code | When |
| --- | --- |
| `export.missing-link` | a result has no link, or the links do not name exactly the given evals and their verdict digests |
| `export.mismatch` | the document does not recompute from the evals byte for byte (an edited score, model or field) |
| `export.malformed` | the file is not such a document |

**Field names are assumed.** No fixture in this repository records either
public format, so every field below is an assumption, and the document says
so in `"fields": "assumed"`. These documents are exports only: other tools
read them, and `tine verify` never does.

| `hf-eval-results` field (assumed) | Value |
| --- | --- |
| `model` | `--model` |
| `results[].dataset.id` | the dataset digest the eval pinned |
| `results[].metric`, `results[].value` | `pass_rate` and its value |
| `results[].source` | `{"name": "opentine", "verified": true}` |
| `results[].details` | passed, total, scorer, threshold, mean score |
| `results[].verifiable_bundle` | the link |

| `eee` field (assumed) | Value |
| --- | --- |
| `model_info.name` | `--model` |
| `evaluation_results[].evaluation_name` | the eval id |
| `evaluation_results[].source_data.dataset` | the dataset digest |
| `evaluation_results[].metric_config` | `pass_rate`, higher is better, range 0 to 1 |
| `evaluation_results[].score_details` | score, passed, total, mean score |
| `evaluation_results[].generation_config` | scorer, scorer version, threshold |
| `evaluation_results[].verifiable_bundle` | the link |

`--json` prints `tine-cli-exports/1`. `tine export hf-eval-results|eee` is
another spelling of these commands.

## Offline fixtures

`tests/data/exports` holds committed trust material for the offline tests: a
certificate OMS bundle over `model/` with the `trusted_root.json` of the test CA
and log that issued it, and an upstream SLSA provenance envelope for
`grader.bin` with the owner policy that trusts its signer. `python -m
tests._export_fixtures_gen` regenerates them. `tests/test_standard_exports_acceptance.py`
runs every export above end to end against them.

## Eval results: Hugging Face `.eval_results` and Every Eval Ever (0.99)

```
tine hub export --format hf-eval-results [--bundle-url URL] [--output FILE] --repo PATH
tine hub export --format eee [--bundle-url URL] [--output FILE] --repo PATH
```

Each verdict this node accepted as `federated` from an opted-in (`--list`)
feed (docs/FEED.md), rechecked against the snapshot it accepted, becomes one row, written as one canonical JSON array to `--output` (`--json`
prints the full output object). Like the other exports these are read by other
tools and never by `tine verify`. Neither public format is recorded in this
repository or its fixtures, so **every field name below is assumed** and the
output says so (`assumed_fields: true`); the values come from the verdict's
claim when it carries them, else `null`.

| Format | Row fields (assumed) |
| --- | --- |
| `hf-eval-results` | `dataset` (claim `dataset`/`eval`), `task` (`task`/`convention`), `metric` (`metric`/`scorer`), `value` (`score`/`value`/`pass_rate`), `source.name` `opentine`, `source.verification` |
| `eee` | `evaluation_name`, `model` (the attested target), `dataset`, `metric`, `score`, `provenance.tool` `opentine`, `provenance.verification` |

`verification` links the row to what checks it: the feed origin, the verdict's
attestation id, the feed size, the witnesses this node counted, the signer and
`--bundle-url` (a verifiable bundle, `tine bundle create`), so a reader can
re-run `tine feed subscribe` or `tine verify` on the source.
