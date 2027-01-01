# CI integrations (0.46)

Three pieces, all in [`actions/`](../actions) and all running opentine's own
code from a pinned PyPI release (`opentine-version`, default: the release the action ships with):

| Piece | Where | What it does |
|---|---|---|
| Gate (GitHub) | `actions/gate/action.yml` | `tine verify`, `tine eval verify`, a VSA gate and one PR comment |
| Gate (GitLab) | `actions/gitlab/templates/opentine-gate.yml` | the same, as a CI/CD component with an MR note |
| Preserve notes | `actions/preserve-notes/action.yml` | re-attaches `refs/notes/tine` after squash and rebase merges |

## The gate

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write     # only for the PR comment
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<pinned sha>
      - uses: 0xcircuitbreaker/opentine/actions/gate@<tag or sha>
        with:
          runs: |
            runs/build.tine
          pubkey: keys/ci.pub
          eval-dirs: evals/nightly
          vsa: vsa/build.json
          vsa-key: keys/remote-vsa.pub
          subject: run:sha256:...
          vsa-resource: tine://acme/heads/main
          vsa-policy: opentine:trust-policy/prod
          vsa-levels: OPENTINE_ADMITTED
```

Each path is checked with `tine verify --json` / `tine eval verify --json`;
the VSA with the SPEC 8.17 verifier under the pinned server key. The job fails
(exit 4) unless at least one check ran and every check passed. Outputs: `ok`
and `summary` (a `tine-ci-gate/1` document,
`docs/schemas/tine-ci-gate-1.schema.json`).

A run or eval folder given without its pinned key (`pubkey`, `eval-pubkey`)
fails as `unpinned`: `tine verify` without a key only proves internal
consistency, which anyone can forge. Read every key (`pubkey`, `eval-pubkey`,
`vsa-key`) from a place the PR cannot change -- the base branch, a secret or a
repository variable -- never from the PR's own checkout. Set `vsa-resource`
so a VSA another tenant earned for the same content-addressed object is
refused (`wrong-resource`).

### Evals

`evals-config: .tine/evals.toml` with `eval-key-file` runs `tine eval ci` before the gate.
The verdicts are signed with your key, so the files that decide them are read from a
reviewed commit, not from the change: the config, its datasets, its JSON Schemas and its
`python:` scorers come from `evals-config-ref`, and only the `outputs` files come from the
checkout. The default is the base of the pull request or merge group, else the commit before
the push; an event with neither fails and asks for `evals-config-ref`. A change to the evals
therefore takes effect once it is merged. The action fetches that commit when the checkout
does not hold it.

To judge with the checkout's own evals, as before, set `evals-config-ref: ${{ github.sha }}`.
Do that only where everyone who can open a pull request may also choose what your key signs.
The input needs an `opentine-version` that has `tine eval ci --config-from`.

The comment is posted once and edited in place on re-runs (it carries
`<!-- opentine-ci-gate -->`). It is built from verdict classes and sanitized,
bounded names only: never raw tool output, environment variables or the token.
Only a comment that starts with the marker and was written by the poster
(`github-actions[bot]`, or `OPENTINE_COMMENT_AUTHOR` for an app token; the
GitLab token's own user) is edited, so a PR author cannot plant a fake gate
comment for it to adopt. A token that cannot write the comment (a fork PR's
read-only `GITHUB_TOKEN`) logs a warning; the gate step alone decides the job.
Every input reaches the shell through `env:`, never through `${{ }}` inside a
script, so a crafted input cannot run a command. No third-party action is used,
so there is nothing else to pin.

The same logic is `python -I -m opentine._ci_run` (inputs as environment
variables: `RUNS`, `EVAL_DIRS`, `PUBKEY`, `EVAL_PUBKEY`, `VSA`, `VSA_KEY`,
`SUBJECT`, `VSA_RESOURCE`, `VSA_POLICY`, `VSA_LEVELS`, `OUT`), so any other CI can call it. Keep the
`-I`: without it Python looks for modules in the current directory first, which here is
the checkout under review.

## GitLab

```yaml
include:
  - project: <group>/opentine
    ref: <tag>
    file: actions/gitlab/templates/opentine-gate.yml
    inputs:
      runs: runs/build.tine
      vsa: vsa/build.json
      vsa-key: keys/remote-vsa.pub
      subject: run:sha256:...
```

The gate needs no token. The MR note needs a project access token with `api`
scope in a masked, protected variable `OPENTINE_GITLAB_TOKEN`; without it the
note is skipped and the gate still decides the job.

## Server-side trust policy

The VSA comes from the remote: `tine serve --trust-policy prod=prod.json
--vsa-dir vsa/ --vsa-signing-key server.key` admits a ref update only when a named
`opentine.admission-policy` covers it and records that policy's name and file
digest in the VSA (see [CLI.md](CLI.md) and SPEC 8.17); the key a gate pins is in
`GET /v1/capabilities` as `vsa.keys`. The key file may be PEM, 32 raw bytes,
base64url text, or the 64 hex digits of a `.pub` file from `tine key generate`. Give the policy
`"refs": ["heads/*", "annotations/*"]`: a push also moves the run's
`annotations/<run digest>` ref when it has one, and a push with any ref the policy
does not cover is refused whole (the error names the ref). A VSA is written only after
the ref has moved, so a refused or conflicting push leaves none. The
server signs VSAs with its own key, never a user's, and nothing in a pushed
repository can choose the policy.

Servers from 0.44 to 0.99.20 wrote the VSA before the ref moved, so a refused or
conflicting push could leave a VSA that passes this gate. If your server ran one of them,
run `tine repo serve check-vsas` there, and pin a new key once the good records are signed
again. Until the gate stops trusting the old key, copies of a wrong VSA still pass. The
steps are in [CLI.md](CLI.md#checking-old-vsas).

## Preserving attribution through squash and rebase

```yaml
on:
  pull_request:
    types: [closed]
permissions:
  contents: write          # push refs/notes/tine; nothing else
jobs:
  notes:
    if: github.event.pull_request.merged
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<pinned sha>
        with: {fetch-depth: 0}
      - uses: 0xcircuitbreaker/opentine/actions/preserve-notes@<tag or sha>
```

A merge commit keeps the PR's commits and their notes; nothing is done. For a
rebase merge each PR commit's note moves to the landed commit with the same
`git patch-id --stable`; for a squash merge every PR note is copied, in order,
onto the squash commit. A landed commit that already has a different note is
left alone. Notes are copied byte for byte, so signed notes stay verifiable.
If another job moved `refs/notes/tine` meanwhile, the action refetches and
retries (three attempts). A PR from a fork gets a read-only `GITHUB_TOKEN` on
`pull_request`, so the push fails there; run the job on `push` to the default
branch, or with a token that may write `refs/notes/tine`, for fork PRs. The logic is `python -I -m opentine._ci_notes --base B
--head H --merged M`.
