# Deprecation policy

This is the deprecation policy that 1.0 criterion 7 asks for. It writes down the
release invariants in [ROADMAP §2](ROADMAP.md#2-invariants-for-every-release)
as rules a user, an integrator or another implementation can rely on. Where this
page and §2 disagree, §2 wins and this page is the bug.

The key words MUST, MUST NOT, SHOULD and MAY have their RFC 2119 meanings, as in
[SPEC "Conformance language"](SPEC.md#conformance-language).

## 1. What is covered

| Surface | Covered by | Where it is defined |
|---|---|---|
| Stored formats: `.tine` v1–v5, repository object formats, pack v1/v3, TINEPACK4/5, `tine-sig/1`–`3`, TINEAES1–4 and every object kind in the SPEC | §2 (readers) and §3 (writers) | [SPEC](SPEC.md), [TINE_FORMAT](TINE_FORMAT.md) |
| Wire formats: the HTTP API, `caps` negotiation, pack transfer | §4 | [API](API.md), [SPEC Part 8](SPEC.md) |
| CLI: commands, flags, exit codes, `--json` output | §5 | [CLI](CLI.md), `tine help --json`, [docs/schemas](schemas) |
| SPEC MUST rules | §6 | [SPEC](SPEC.md) |
| Python API | §7 | the `opentine` package |

The 0.48 release was the freeze cutoff: from 0.48 to 1.0 no object kind or wire
format is added (`tests/freeze_inventory.py`). This policy says how the frozen
set may still change: by adding, never by taking away from readers.

## 2. Readers: old formats stay readable for ever

1. Every format a release could write MUST stay readable by every later release,
   with no time limit. This covers `.tine` v1–v4 (and v5 from 0.40), pack
   v1/v3, TINEPACK4, `tine-sig/1`–`3` and TINEAES1–4, as listed in ROADMAP §2,
   and every object kind in `tests/freeze_inventory.py`.
2. A deprecated format is deprecated for **writing** only. Reading it is never
   deprecated, never warns and is never removed.
3. Verification of an old signature or digest MUST give the same verdict it gave
   when it was written. A signature that verified does not start failing because
   its scheme was deprecated.
4. Stored forms (compression, deltas, chunk manifests, dictionaries) MUST be
   reversible and MUST be checked against the object id on read. A new stored
   form MAY be added at any time; the forms before it stay readable.
5. Digests and signatures cover canonical RFC 8785 bytes only. A change that
   alters the canonical bytes for the same input, such as a new redaction
   ruleset, MUST be named in the release notes. Each run records the
   `redaction_ruleset` that produced it.
6. The compatibility fixtures under `tests/fixtures/compat/` come from the real
   published releases, and `tests/test_backwards_compat.py` gates every release
   on reading them. A fixture is never removed.

## 3. Writers: the deprecation window

1. **A new file format becomes the default no earlier than two minor releases
   after its reader ships.** A file cannot negotiate with its reader, so the
   window is how a reader gets to users before the files do. Example: the
   `.tine` v5 reader shipped in 0.40 and v5 became the default writer in 0.42.
2. The previous writer stays available behind an explicit choice for at least
   the same window after the default changes (today `tine --for-legacy`,
   `tine --format 4` or `OPENTINE_FORMAT=4`, see [CLI](CLI.md)).
3. A deprecated writer prints one deprecation warning per process on stderr,
   names its replacement, and is marked "Deprecated for writing (version+)" in
   the SPEC section that defines it.
4. A deprecated writer MAY be removed only in a major release, and only when the
   reader for its replacement has shipped for at least two minor releases. Its
   reader stays (§2).

## 4. Wire formats

1. A wire format MAY become the default sooner than a file format, but only
   toward a peer that advertises support for it through `caps` (or the pack
   format list). A peer that does not advertise it keeps getting the old form.
2. The **0.34 peer compatibility** job runs on every CI build: the published
   0.34 release reads the repository, pack and `--for-legacy` `.tine` files the
   current tree writes and a 0.34 HTTP client fetches from the current server (`scripts/peer_compat_034.py`, job
   `peer-compat-034` in `.github/workflows/ci.yml`). A gap the 0.34 reader
   cannot close by design is pinned in the script's `KNOWN_GAPS` with its
   reason. That list may only shrink.
3. A route or capability is retired only in a major release, and only after it
   was marked deprecated in [API](API.md) and in the OpenAPI document for at
   least two minor releases.

## 5. CLI: commands, flags, exit codes and `--json`

1. **Commands and flags.** A command or flag is never removed in a minor
   release. A renamed spelling keeps the old one working with the same output
   and exit code, as the 0.16 noun groups did (see the top of [CLI](CLI.md)).
   A deprecated flag prints one warning on stderr naming its replacement and is
   marked deprecated in `docs/CLI.md` and `tine help --json`. It MAY be removed
   in the next major release after at least two minor releases of warnings.
   The one exception is the pre-1.0 removal in §5.3.
2. **Exit codes.** The codes in [CLI "Errors, `--json` and exit codes"](CLI.md)
   keep their meaning. A command MAY move from the generic `1` to a more
   specific code when it is revised, and the release notes MUST say so. A code
   never changes to mean something else.
3. **`--json` output.** Every `--json` document has a published JSON Schema in
   `docs/schemas` and the test suite validates the output against it. In a
   minor release a document MAY gain fields and MUST NOT remove, rename or
   change the type or meaning of one. A breaking change publishes a new schema
   id (for example `tine-cli-x-2` beside `tine-cli-x-1`); the old shape stays
   available behind an explicit flag for at least two minor releases and is
   removed only in a major release.
4. Human-readable output is not an interface and may change in any release.
   Scripts should use `--json`.

### 5.3 Pre-1.0 removal of the legacy CLI (0.99.16)

By the owner's explicit decision ("remove legacy commands in the next version
before v1.x.x"), 0.99.16 removed the legacy command spellings before 1.0 instead
of at 1.0. This is a one-time pre-1.0 exception to §5.1; from 1.0 on, §5.1 holds
without exception. What was removed is duplicate surface only:

* every command spelling §8 listed as deprecated (0.85, 0.99.9, 0.99.10);
* the hyphenated low-level verbs `repo-show`, `repo-diff`, `repo-fork`,
  `repo-resume`, `repo-search`, `repo-log` and `repo-verify`, and `migrate-v3`,
  whose canonical spellings are `tine repo show|diff|fork|resume|search|log|verify`
  and `tine repo migrate --to-v3` (they were documented as kept; this decision
  supersedes that).

No capability was removed. Each replacement below reaches the same handler with
the same flags, exit codes and `--json` schema, so every stored format in §2
(`.tine` v1-v5, packs, bundles, signatures, AES-encrypted runs) stays readable and
verifiable through a canonical command; the `--legacy` reader flags on `show`,
`diff`, `search`, `fork`, `tag` and `log` are format readers, not legacy commands,
and stay. Permanent argv (`tine keygen`, `tine why`, `tine custody`, `tine
incident record`, `tine bom export`, ...) was not touched.

A removed spelling fails with exit 2 and one usage line naming its replacement,
``tine: error: `tine OLD` was removed in 0.99.16; use `tine NEW` ``; under
`--json` stdout carries the `tine-cli-error-1` object (`"code": "usage"`). The map
below is used only for that message: nothing is executed through it.

Frozen `--json` schemas are unchanged. A schema whose `command` names a removed
spelling is still printed by its replacement (the same handler), with one
exception: `tine-cli-feed-hub-1` was printed only when `tine feed hub|report|export`
was typed, and the replacements `tine hub verdicts|delist-verdict|export` print
`tine-cli-hub-verdicts-1`. The `tine-cli-feed-hub-1` schema file stays published,
byte for byte, so documents already written still validate; no command emits it
after 0.99.16.

<!-- BEGIN removed: generated by scripts/gen_cli_spellings.py; do not edit -->
| Removed spelling | Use instead | Deprecated since | Removed in |
| --- | --- | --- | --- |
| `tine actions` | `tine agent actions` | 0.99.10 | 0.99.16 |
| `tine attest` | `tine trust attest` | 0.99.10 | 0.99.16 |
| `tine audit` | `tine agent audit` | 0.99.10 | 0.99.16 |
| `tine audit-kit` | `tine safety audit-kit` | 0.99.10 | 0.99.16 |
| `tine auditor` | `tine eval auditor` | 0.99.10 | 0.99.16 |
| `tine case` | `tine safety case` | 0.99.10 | 0.99.16 |
| `tine compliance` | `tine safety compliance` | 0.99.10 | 0.99.16 |
| `tine containment` | `tine safety containment` | 0.99.10 | 0.99.16 |
| `tine context` | `tine repo context` | 0.99.10 | 0.99.16 |
| `tine elicit` | `tine study elicit` | 0.99.10 | 0.99.16 |
| `tine evaluate` | `tine eval score` | 0.99.10 | 0.99.16 |
| `tine evidence export` | `tine export evidence` | 0.99.10 | 0.99.16 |
| `tine experiment` | `tine study experiment` | 0.99.10 | 0.99.16 |
| `tine experts` | `tine agent experts` | 0.99.10 | 0.99.16 |
| `tine exports` | `tine export` | 0.99.9 | 0.99.16 |
| `tine feed export` | `tine hub export` | 0.99.10 | 0.99.16 |
| `tine feed hub` | `tine hub verdicts` | 0.99.10 | 0.99.16 |
| `tine feed report` | `tine hub delist-verdict` | 0.99.10 | 0.99.16 |
| `tine hold` | `tine repo hold` | 0.99.10 | 0.99.16 |
| `tine inspect` | `tine eval inspect` | 0.99.10 | 0.99.16 |
| `tine integrity` | `tine safety integrity` | 0.99.10 | 0.99.16 |
| `tine interp` | `tine safety interp` | 0.99.10 | 0.99.16 |
| `tine judge` | `tine eval judge` | 0.99.10 | 0.99.16 |
| `tine keyless` | `tine trust keyless` | 0.99.10 | 0.99.16 |
| `tine keys` | `tine key` | 0.85 | 0.99.16 |
| `tine keys lint` | `tine key lint` | 0.85 | 0.99.16 |
| `tine label` | `tine eval label` | 0.99.10 | 0.99.16 |
| `tine migrate-v3` | `tine repo migrate --to-v3` | never (duplicate low-level spelling) | 0.99.16 |
| `tine monitor` | `tine safety monitor` | 0.99.10 | 0.99.16 |
| `tine object` | `tine repo object` | 0.99.10 | 0.99.16 |
| `tine op` | `tine repo op` | 0.99.10 | 0.99.16 |
| `tine op log` | `tine repo op log` | 0.99.10 | 0.99.16 |
| `tine op verify` | `tine repo op verify` | 0.99.10 | 0.99.16 |
| `tine organism` | `tine safety organism` | 0.99.10 | 0.99.16 |
| `tine oversight` | `tine safety oversight` | 0.99.10 | 0.99.16 |
| `tine plugin` | `tine plugins` | 0.85 | 0.99.16 |
| `tine plugin export` | `tine plugins export` | 0.85 | 0.99.16 |
| `tine price` | `tine pricing reprice` | 0.85 | 0.99.16 |
| `tine provenance` | `tine trust provenance` | 0.99.10 | 0.99.16 |
| `tine proxy` | `tine trust proxy` | 0.99.10 | 0.99.16 |
| `tine publish` | `tine share publish` | 0.99.10 | 0.99.16 |
| `tine purge` | `tine repo storage purge` | 0.99.10 | 0.99.16 |
| `tine rebase` | `tine fork --onto` | 0.99.10 | 0.99.16 |
| `tine remote rm` | `tine remote remove` | 0.99.9 | 0.99.16 |
| `tine repo-diff` | `tine repo diff` | never (duplicate low-level spelling) | 0.99.16 |
| `tine repo-fork` | `tine repo fork` | never (duplicate low-level spelling) | 0.99.16 |
| `tine repo-log` | `tine repo log` | never (duplicate low-level spelling) | 0.99.16 |
| `tine repo-resume` | `tine repo resume` | never (duplicate low-level spelling) | 0.99.16 |
| `tine repo-search` | `tine repo search` | never (duplicate low-level spelling) | 0.99.16 |
| `tine repo-show` | `tine repo show` | never (duplicate low-level spelling) | 0.99.16 |
| `tine repo-verify` | `tine repo verify` | never (duplicate low-level spelling) | 0.99.16 |
| `tine reproduce` | `tine study reproduce` | 0.99.10 | 0.99.16 |
| `tine retention` | `tine repo storage retention` | 0.99.10 | 0.99.16 |
| `tine sabotage` | `tine study sabotage` | 0.99.10 | 0.99.16 |
| `tine scitt` | `tine trust scitt` | 0.99.10 | 0.99.16 |
| `tine share create` | `tine share link create` | 0.99.9 | 0.99.16 |
| `tine share list` | `tine share link list` | 0.99.9 | 0.99.16 |
| `tine share revoke` | `tine share link revoke` | 0.99.9 | 0.99.16 |
| `tine share-link` | `tine share link` | 0.99.9 | 0.99.16 |
| `tine share-link create` | `tine share link create` | 0.99.9 | 0.99.16 |
| `tine share-link list` | `tine share link list` | 0.99.9 | 0.99.16 |
| `tine share-link revoke` | `tine share link revoke` | 0.99.9 | 0.99.16 |
| `tine tenant` | `tine share tenant` | 0.99.10 | 0.99.16 |
| `tine threshold` | `tine safety threshold` | 0.99.10 | 0.99.16 |
| `tine timestamp` | `tine trust timestamp` | 0.99.10 | 0.99.16 |
| `tine touched` | `tine agent touched` | 0.99.10 | 0.99.16 |
| `tine trends` | `tine study trends` | 0.99.10 | 0.99.16 |
| `tine tripwire` | `tine safety tripwire` | 0.99.10 | 0.99.16 |
| `tine trust evaluate` | `tine eval score` | 0.99.10 | 0.99.16 |
| `tine trust keygen` | `tine key generate` | 0.99.10 | 0.99.16 |
| `tine uplift` | `tine study uplift` | 0.99.10 | 0.99.16 |
| `tine verify-report` | `tine trust verify-report` | 0.99.10 | 0.99.16 |
| `tine verify-tag` | `tine trust verify-tag` | 0.99.10 | 0.99.16 |
| `tine view` | `tine export html` | 0.99.10 | 0.99.16 |
| `tine watch` | `tine repo op watch` | 0.99.10 | 0.99.16 |
| `tine who` | `tine agent who` | 0.99.10 | 0.99.16 |
| `tine witness` | `tine trust witness` | 0.99.10 | 0.99.16 |
<!-- END removed -->

## 6. SPEC MUST rules

1. A MUST in the SPEC is a contract with other implementations (the TS verifier,
   the `tine-verify.pyz` and third parties). It is not relaxed or removed in a
   minor release.
2. A MUST may be tightened only when every reader that followed the old rule
   still accepts every file a conforming writer produces under the new one.
   Otherwise the change waits for a new format version, which then follows §3.
3. A new MUST, SHOULD or MAY is added with conformance vectors in
   `docs/conformance/vectors`, and Python, the TS verifier and the pyz answer
   them (`tests/test_freeze_cutoff.py`).
4. A section that defines a deprecated writer keeps its full reader rules,
   marked "Deprecated for writing", for as long as the format is readable, which
   is for ever.

## 7. Python API

The public `opentine` API follows the CLI rules in §5.1: a public name is never
removed in a minor release; a deprecated one raises `DeprecationWarning` for at
least two minor releases first. Names starting with `_` are private and may
change in any release.

## 8. Current deprecations

Each entry keeps working until the removal version. A deprecated flag prints one
stderr notice naming the replacement (`OPENTINE_NO_DEPRECATION=1` silences it);
Python names raise `DeprecationWarning`. Legacy format writers are not on this
list: they follow §3. The deprecated command spellings that were listed here
were removed in 0.99.16 (§5.3).

| Deprecated | Since | Replacement | Removal |
|---|---|---|---|
| `--sign-key` (cost, custody record, fleet record, import git-ai, attribution writes, attach) | 0.85 | `--key` | 1.0 |
| `opentine.tools.python.execute_unsafe_legacy` | 0.85 | `execute()` with a `PythonPolicy` | 1.0 |
| `opentine.policies.secure_profile`, `dev_profile`, `isolated_profile` | 0.85 | build a `PolicySet` and bind each tool's own policy (an Agent records these profiles, it does not enforce them) | 1.0 |
| `opentine.billing.engine.now_utc` | 0.85 | `datetime.now(UTC)` | 1.0 |
| `opentine.repository.ops.linked_objects` | 0.85 | none (unused) | 1.0 |
| `opentine.remote.backend.valid_ref` | 0.85 | `normalize_ref` | 1.0 |
| `pip install opentine[crypto]` | 0.85 | nothing: `cryptography` is a core dependency | 1.0 |
| `pip install opentine[compat]` | 0.85 | `opentine[openai]` (the same package) | 1.0 |

`tine cost` stays the noun for costs recorded at capture; `tine pricing` is the
noun for the catalog and for repricing. `tine verify --sign-key` keeps its
spelling: `verify` takes keys to trust, so a bare `--key` there would be
ambiguous. The extras stay installable until removal.

Kept, not removed in 0.99.16 (they are aliases, not deprecated spellings): the
demoted git verbs `tine reset`, `tine branch`, `tine config`, `tine tag` and
`tine cherry-pick` (canonical `tine repo VERB`); the pre-0.16 storage verbs `tine
gc`, `du`, `fsck`, `prune`, `repack`, `compress`, `reindex`, `pack`, `reflog`,
`worktree`, `archive` and `bundle`; and the permanent argv `tine keygen`, `tine
custody`, `tine why`, `tine incident` and `tine bom export`, and the agent-hook argv
`tine monitor gate` and `tine organism gate` (the docs up to 0.94 told users to put
them in hook configs, where an exit 2 blocks every tool call; the rest of `tine
monitor` and `tine organism` is removed). `tine fork RUN --onto
MODEL` is still parsed by the internal `rebase` parser, so its `--json` keeps
`"command": "rebase"`. `tine evidence report` and `tine issue` stay.

## 9. Release notes

Every release's CHANGELOG has a **Compatibility** section. It lists any new
deprecation (with the release that may remove it), any change in canonical
bytes, any exit code that became more specific, and any pinned 0.34 peer gap
that was added or closed.
