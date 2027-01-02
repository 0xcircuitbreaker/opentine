# Release Process

OpenTine releases use one validated wheel/sdist pair for both the GitHub release
and PyPI. The tag workflow does not rebuild between destinations and does not
store a PyPI password or API token.

## One-time trusted-publisher setup

These repository and PyPI settings are external to Git and must exist before a
tag is pushed:

1. Protect `main` with the complete `CI` workflow and add a tag ruleset that
   prevents updates or deletion of release tags matching `v*`.
2. In GitHub, create an environment named exactly `pypi`.
3. Require a reviewer for that environment and restrict deployments to release
   tags. Do not add a PyPI token as an environment secret.
4. Enable GitHub private vulnerability reporting for the repository so the
   reporting link in `SECURITY.md` is available to outside researchers.
5. In the existing PyPI `opentine` project's Publishing settings, add a GitHub
   trusted publisher with:

   - Owner: `0xcircuitbreaker`
   - Repository: `opentine`
   - Workflow: `publish.yml`
   - Environment: `pypi`

The environment name is part of PyPI's OIDC identity and must match the workflow.
`publish.yml` defines five jobs: `gates`, `build`, `artifact-smoke`,
`github-release`, and `pypi`. Two of
them hold `id-token: write`: `github-release` uses it to attest build
provenance, and `pypi` uses it to mint the PyPI publishing credential. Only
`pypi` declares `environment: pypi`, and PyPI's trusted-publisher binding
requires that environment claim in the OIDC token, so `github-release` cannot
publish despite holding the same permission. The `gates` job runs the
architecture check, ruff and the test suite with every extra installed; the
`build` job, which waits for it and produces the artifacts, installs only the
`release` extra (`build`, `hatchling`, `twine`), so no test tooling or provider
SDK is present in the environment that makes the released bytes. Neither holds
an identity-token permission.

## Supply-chain checks

These run outside the release path and never gate a tag directly, but a red run
on `main` should be fixed before tagging:

- `supply-chain.yml` (push, pull request, weekly): `pip-audit` over every
  hash-locked dependency in `uv.lock`, `zizmor` static analysis of the workflows
  themselves, and a CycloneDX SBOM of the runtime dependencies uploaded as the
  `opentine-sbom` build artifact. Every job is read-only.
- `codeql.yml`: CodeQL analysis of the Python sources.
- `scorecard.yml`: OpenSSF Scorecard, published and uploaded to code scanning.
- `.github/dependabot.yml`: weekly update PRs for `pip` and `github-actions`,
  with a seven-day cooldown. Actions stay pinned by full commit SHA; review a
  Dependabot bump like any other change to the release path.

All workflows declare `permissions: {}` or `contents: read` at the top and grant
anything more per job, with a comment saying why. Run `uvx zizmor .github`
before changing a workflow.

## Automatic release on green (`release-on-green.yml`)

Releases need no manual tag: this workflow is on by default (the repository
variable `AUTO_RELEASE` set to `false` turns it off). A release ships like this:

1. Prepare the release commit as in the checklist below (version in
   `pyproject.toml` and `opentine/_version.py`, changelog date, pinned URLs) and
   merge its PR with a squash subject of the form `X.Y.Z — Title`, with an em
   dash; GitHub's appended ` (#NNN)` is fine.
2. When the `CI` workflow completes on the resulting push to `main`,
   `release-on-green.yml` runs. It proceeds only if that CI run succeeded, was a
   `push` to `main` from this repository (never a pull request or fork), the
   head commit's subject matches `^(\d+\.\d+\.\d+) — `, that version equals
   the version in both `pyproject.toml` and `opentine/_version.py` at that exact
   commit, the commit is still on `main`, the tag `vX.Y.Z` does not exist yet,
   and the same successful-`ci.yml` query `publish.yml` uses passes.
3. It then creates the annotated tag `vX.Y.Z` (message `opentine X.Y.Z`) on that
   commit through the API and dispatches `publish.yml` on the tag
   (`gh workflow run publish.yml --ref vX.Y.Z -f tag=vX.Y.Z`): a tag created with
   `GITHUB_TOKEN` does not fire `push` workflows. The job holds only
   `contents: write` (the tag) and `actions: write` (the dispatch), and checks
   out no code.
4. `publish.yml` runs exactly as for a pushed tag. Every job resolves the tag
   from `RELEASE_TAG` (the dispatch input, or the pushed ref), and `gates`
   refuses a dispatch unless it runs on `refs/tags/<input>`, the tag is
   annotated and points at the checked-out commit, and that commit is on
   `main`. All other gates, the attestation and the `pypi` environment are
   unchanged.

**Catch-up after a red release commit.** If CI fails on the release commit and
a later fix commit on `main` goes green, the green run still releases: when the
head commit is not itself a release commit, the job reads the version from
`pyproject.toml` and `opentine/_version.py` at the head (they must agree), and
if `vX.Y.Z` does not exist yet and the commit that introduced that version (the
most recent commit in the head's history, via the commits API, whose subject is
`X.Y.Z — …`) is found, it tags `vX.Y.Z` on the *green head* (the release plus
its fixes) with message `opentine X.Y.Z` and dispatches `publish.yml`. Every
other guard above (still on `main`, tag absent, the successful-`ci.yml` query)
applies unchanged.

Any other non-release commit simply ends the job green with nothing done. To stop
automatic releases, set the repository variable `AUTO_RELEASE` to `false` or
disable the workflow; it is on by default. Manual tagging (step 5 of the
checklist) still works exactly as before. For a release with no human step at
all, the `pypi` environment must have no required reviewers; with a reviewer it
still waits for approval at step 6.

## Release checklist

1. Confirm the working tree is clean and the version in `pyproject.toml` and
   `opentine/_version.py` is the intended release. Verify the bundled pricing
   catalog and confirm its private signing key is backed up in controlled storage
   outside both the checkout and CI:

   ```bash
   tine pricing check opentine/data/pricing_catalog.json
   ```

   Then check that no price card goes stale soon, for the planned release date:

   ```bash
   python scripts/check_pricing_catalog.py --at YYYY-MM-DD
   python scripts/compare_prices.py   # reads the providers' price pages
   ```

   Fix what they report in the next signed catalog. A finding that is fine as it is
   goes in `scripts/pricing_exceptions.json` with a reason and its own last day.
   `tine pricing update` reads `opentine/data/pricing_catalog.json` from `main`, so a
   newly signed catalog reaches users who ask for it as soon as it is merged.
2. Update the two things no gate enforces, in the release commit itself:

   - Set the heading date of the top `CHANGELOG.md` entry to the date the tag
     will actually be pushed. Nothing checks it, and a stale date is the only
     record a reader has of when the release happened.
   - Bump every pinned documentation URL to the new version. They live in
     exactly two files: `README.md`, which carries a `raw.githubusercontent.com`
     logo and a set of `blob/<tag>/` documentation links, and `pyproject.toml`,
     whose `Documentation` and `Changelog` project URLs are pinned the same way.
     The pins are correct, because `pyproject.toml` sets `readme = "README.md"`
     and relative links in the PyPI long description resolve against `pypi.org`,
     but nothing bumps them, so they must be bumped by hand at every version.
     The failure mode of a missed pin is not a 404: a surviving `v0.3.0` link in
     a later release resolves and serves documentation for code the reader is
     not running. Do not work from a remembered count: run
     `grep -n 'v0\.3\.0' README.md pyproject.toml` with the outgoing version to
     enumerate every pin, bump each line it prints, and rerun the same command
     until it prints nothing.

   Note that until the tag is pushed these URLs do not resolve at all, so the
   rendered landing page and the built distribution metadata both carry dead
   links between the release commit and step 5. Check them after tagging, not
   before.
3. Merge the release commit to `main` and push it there. The tag must point at a
   commit that is an ancestor of `origin/main`: before it builds anything, the
   tag workflow runs `git merge-base --is-ancestor "$release_commit"
   origin/main` and fails closed. Tagging from an unmerged release branch burns
   the tag, and the tag ruleset in the setup above forbids moving or deleting
   it, so recovery requires a version bump.
4. Require the complete Linux/macOS/Windows CI matrix to pass on that exact
   commit. The tag workflow independently queries the Actions API for a
   successful `ci.yml` run and fails closed, and that query is scoped
   `branch=main&event=push` with `head_sha` equal to the tagged commit. Two
   consequences follow. A green `pull_request` run on the same SHA does not
   satisfy the check, because `ci.yml` records pull-request runs under
   `event=pull_request`. And the tagged commit must be the SHA `main` was
   actually pushed to: if the merge produced a new squash or merge commit, tag
   that commit rather than the pre-merge one, because only the new tip has a
   push run on `main`.
5. Create an annotated tag, preferably signed, whose name is exactly the package
   version prefixed with `v`, then push only that tag. Both properties are
   enforced rather than conventional: the workflow requires `git cat-file -t` on
   the tag name to report `tag`, which a lightweight tag does not, and it
   requires the version `import opentine` reports, prefixed with `v`, to equal
   the tag name. Signing is not checked. Tag the commit `main` was pushed to,
   not whatever the local checkout is on: fetch `main`, confirm its tip is the
   release commit, and name it explicitly.

   ```bash
   git fetch origin main
   git log -1 --oneline origin/main
   git tag -s v0.3.0 -m "OpenTine 0.3.0" origin/main
   git push origin v0.3.0
   ```

6. Review and approve the protected `pypi` deployment after the `build` and
   `github-release` jobs pass. `gates` runs the fast gates and test suite;
   `build` then runs the source and version checks, the CI gate, both builds,
   the inventory, metadata, and installed-wheel checks, and generates the
   CycloneDX SBOM (`opentine.cdx.json`). `build` also builds
   `tine-verify.pyz` with `scripts/build_verifier.py --check` (see below). The
   GitHub release carries the SBOM and the pyz and lists both in `SHA256SUMS`;
   PyPI receives only the wheel and sdist.
7. Verify that PyPI and the GitHub release contain the same wheel and sdist.
   Check `SHA256SUMS` and the GitHub build-provenance attestation:

   ```bash
   sha256sum -c SHA256SUMS
   gh attestation verify opentine-0.3.0-py3-none-any.whl \
     --repo 0xcircuitbreaker/opentine
   gh attestation verify tine-verify.pyz --repo 0xcircuitbreaker/opentine
   ```
8. Now that the tag exists, follow the pinned URLs from step 2 and confirm they
   resolve: the rendered `README.md` on GitHub and the project links on PyPI.

PyPI distributions are immutable. If publication fails after either destination
has accepted an artifact, diagnose the existing workflow run; never rebuild and
upload different bytes under the same version.

## 1.0 criteria evidence (0.50)

- **Criterion 3, the 0.34 peer compatibility job.** `peer-compat-034` in
  `.github/workflows/ci.yml` runs `scripts/peer_compat_034.py` against the
  published `opentine[zstd]==0.34.0` on every build and keeps its JSON report.
  Pinned gaps (`KNOWN_GAPS`) may only shrink; see [DEPRECATION.md](DEPRECATION.md).
- **Criterion 5, 30 days of nightly stress.** `.github/workflows/nightly-stress.yml`
  runs at 03:17 UTC and uploads `nightly-summary` (a JSON summary of every job).
  Read the streak with
  `GITHUB_TOKEN=... python scripts/stress_streak.py --repo OWNER/NAME --need 30`;
  it exits 0 only when the 30 consecutive green UTC days reach today (or
  yesterday, while today's run is pending). A skipped night breaks the streak,
  a manual run never fills one, and a workflow that stopped running counts zero.
  Not met until 30 real scheduled nights on the default branch are green.
- **Flake waivers (0.51).** A red or missing scheduled night may be waived only
  by a committed record in `docs/bench/stress-waivers.json`: an object with a
  `waivers` list whose entries name the `night` (UTC date), the date it was
  `recorded` (not before the night), the `owner` who answers for it, the proven
  infrastructure `cause` (a runner outage, an image regression, a GitHub
  incident; never a test that failed on our code) and the `evidence` (a link to
  the incident or run). A waived night neither counts towards nor breaks the
  streak. `scripts/stress_streak.py` refuses (exit 2) any undated, unowned,
  causeless, evidence-free, duplicate or back-dated waiver, so a waiver cannot
  be added quietly: it is a reviewed commit. Waivers are signed: every commit
  that touches the waiver file must carry a good git signature, and
  `scripts/check_release_gates.py` reports `waivers-signed` red otherwise. The nightly summary job stores the
  current streak as `nightly-streak.json` next to `nightly-summary`;
  `docs/bench/nightly-streak.json` is the same plain data (not an object kind),
  refreshed with `python scripts/stress_streak.py --repo OWNER/NAME --write
  docs/bench/nightly-streak.json`.
- **Criterion 7, the deprecation policy.** Published as [DEPRECATION.md](DEPRECATION.md);
  the criterion asks only that it be published, so it counts as met; maintainer
  and counsel review of its wording is still advisable before 1.0.

## The nightly soak and the cross-verifier check (0.80)

- **`.github/workflows/nightly-soak.yml`** runs at 04:41 UTC and on demand: the
  test suite on Linux and Windows, three-way parity on the pinned vectors and
  on a loop fixture repository, the format-reader fuzzer at 200,000 inputs per
  target and the storage bench. Every job uploads its results (`soak-*`
  artifacts); the summary job writes `soak-summary.json` (artifact
  `nightly-soak-summary`) and the run summary with
  `scripts/nightly_summary.py --title "Nightly soak"`, and is red on a red
  night. The 1.0 re-evaluation (ROADMAP §12, "1.0 re-evaluation (0.80)") reads
  seven consecutive green scheduled nights after the 0.80 tag.
- **`scripts/verify_everywhere.py TARGET...`** checks a repository, a `tine
  bundle` file or a folder of signed record files with the Python reference, a
  freshly built `tine-verify.pyz` and the TS verifier (`npm ci && npm run
  build` in `ts/verifier`; `--require-ts` makes a missing build exit 2). Every
  object is decoded under its own oid and its links checked against the store;
  every signed record (`attestation` or `annotation` objects, `*.json` record
  files with a `tine-attest` block) is verified under its embedded key. Any
  disagreement, gap or record that does not verify exits 1
  (`--allow-invalid` reports disagreements only). `--json` prints one
  `opentine-verify-everywhere/1` report: `ok`, `cases`, `verifiers` and
  `problems`. Run it on a loop's repository and record folder before
  publishing them.

## The 72-hour fuzz run (0.53, criterion 1)

`scripts/fuzz.py` fuzzes every reader that takes untrusted bytes, one target
each: `otlp-spans` and `otlp-logs` (OTLP protobuf ingest), `tine` (`.tine`
v4/v5, plain or TINEZ1, then `verify_integrity`), `pack` (TINEPACK3-6 wire
packs), `hec` (HEC1 bodies, 0.81: refusals must carry a published reason code,
accepted tables must survive a re-encode), `localpack` (storage-v3 `.tidx`/`.tpk` with codec-3 dictionaries) and
`dsse` (the in-toto run attestation and `replay/v1` DSSE verifiers). Seeds are
the conformance vectors (`docs/conformance/vectors`), the `.tine` fixtures,
TINEPACK4/5 re-spellings of the vector packs and the triaged regressions. The
oracle: an input reads, or is refused with the reader's documented error
(`ValueError` and kin, `RecursionError`); any other exception, or an input
slower than 5 s, is a crash. The verifiers that answer a result
(`verify_integrity`, the in-toto `verify_envelope`) must not raise at all, and
a DSSE envelope either verifier accepts must carry a signature that an
independent PAE check confirms. An input still running after 120 s is saved
as a `hang` by a watchdog and the run exits 1 (a hung reader cannot be
interrupted, so the run stops there).

- **CI (bounded).** The `fuzz-otlp` job in `ci.yml` runs
  `scripts/fuzz.py --iterations 20000` (per target, seeded by the run id)
  after the OTLP run, inside the job's `timeout-minutes: 30`; the suite runs
  a few hundred inputs per target (`tests/test_fuzz_harness.py`).
- **The human run (72 h).** On a dedicated machine, from a clean checkout of
  the release candidate:

  ```bash
  uv sync --locked --all-extras
  OPENTINE_FUZZ_HOURS=72 uv run python scripts/fuzz.py --seed "$(date +%s)" \
      --report-every 600 --crashes fuzz-crashes 2>&1 | tee fuzz-72h.log
  uv run python scripts/fuzz_otlp.py --atheris --hours 72  # optional: coverage-guided OTLP, if atheris is installed
  ```

  The targets take turns of `--report-every` seconds, so each gets an equal
  share and the log has a line per turn. The run passes when it exits 0 after
  the full 72 hours; keep the log and the seed with the release evidence.
- **Crash triage.** Each crash is `fuzz-crashes/<target>/<sha256[:16]>.bin`
  (a multi-part `localpack` input is framed, `TINEFUZZ1`) with the traceback
  (or `slow`, or `hang`) in the `.txt` beside it. Reproduce with
  `python scripts/fuzz.py --reproduce fuzz-crashes/<target>/<name>.bin`, fix the
  reader so the input is refused with its documented error, and commit the
  `.bin` under `tests/fuzz_regressions/<target>/`: the suite replays every
  file there and the fuzzer seeds from it.

`scripts/fuzz.py` flips bytes, so most packs stop at a checksum. `python -m
tests.packfuzz` instead builds a pack of any format, changes one field, stream or object
and seals it again. The Python and the TypeScript reader must give the same answer, and
each read is held to a bound on its work and memory that depends on the size of the pack,
in counts, not seconds. The suite runs 800 packs, the parity job 10,000 and the nightly
soak an hour. A pack that fails is kept in `fuzz-crashes/pack/` as above.

## Standing release gates (0.51)

Every push to `main` produces evidence for each standing 1.0 gate:
`ci.yml` runs `parity`, `peer-compat-034`, `audit-kit` (on Linux also inside
`unshare --net`) and `leave-service`; `bench.yml` runs the criterion-6 gate
(bytes within 5% of 0.40.0, ubuntu-24.04, single-threaded) and uploads
`bench-report-<sha>`; `nightly-stress.yml` keeps the green streak. Before
tagging, check the release commit:

```bash
python scripts/check_release_gates.py "$(git rev-parse HEAD)" --repo 0xcircuitbreaker/opentine --need 30
```

It reads the Actions API through `gh` and prints one JSON object with each
gate's status (`green`, `red`, `pending` or `missing`); exit 0 only when every
gate is green. Without `gh` it says why it skipped and exits 0 (`--require`
makes that exit 3); it is never needed offline. Until the 30-night streak is
met, pass a lower `--need` only for a waypoint release and say so in its notes.

## `tine-verify.pyz` (0.39)

The release carries `tine-verify.pyz`, a zipapp that verifies `.tine` files and
evidence folders with nothing but Python 3.11+. It needs no pip, no native code
and no network. `opentine/_pyz_build.py` builds it from `opentine/_pyz/`, plus
`opentine/kernel.py` and `opentine/_ed25519_order.py` vendored verbatim.

The build is reproducible. Members are stored, not deflated, in sorted order.
Each has the same timestamp (`SOURCE_DATE_EPOCH`, which the `build` job sets to
the release commit's time), mode 0644 and LF line endings. Anyone can rebuild
the pyz from the tag and compare the bytes:

```bash
git checkout v0.39.0
SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)" \
  python3 scripts/build_verifier.py --out rebuilt --check
sha256sum rebuilt/tine-verify.pyz   # equals the tine-verify.pyz line in SHA256SUMS
```

`--check` builds twice and fails unless the two builds are identical. The asset
is covered by `SHA256SUMS` and by the same build-provenance attestation as the
wheel and sdist. For the same sources, `tine export evidence --with-verifier`
writes the same bytes into the folder it exports.
