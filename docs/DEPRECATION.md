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

Each entry keeps working until the removal version. CLI spellings print one
stderr notice naming the replacement (`OPENTINE_NO_DEPRECATION=1` silences it);
Python names raise `DeprecationWarning`. Legacy format writers are not on this
list: they follow §3.

| Deprecated | Since | Replacement | Removal |
|---|---|---|---|
| `tine keys lint` | 0.85 | `tine key lint` | 1.0 |
| `tine plugin export` | 0.85 | `tine plugins export` | 1.0 |
| `tine price RUN` | 0.85 | `tine pricing reprice RUN` (`tine show RUN --price` also works) | 1.0 |
| `tine share-link create` | 0.99.9 | `tine share link create` | 1.0 |
| `tine share-link revoke` | 0.99.9 | `tine share link revoke` | 1.0 |
| `tine share-link list` | 0.99.9 | `tine share link list` | 1.0 |
| `tine share create` | 0.99.9 | `tine share link create` | 1.0 |
| `tine share revoke` | 0.99.9 | `tine share link revoke` | 1.0 |
| `tine share list` | 0.99.9 | `tine share link list` | 1.0 |
| `tine exports VERB` | 0.99.9 | `tine export VERB` | 1.0 |
| `tine remote rm NAME` | 0.99.9 | `tine remote remove NAME` | 1.0 |
| `tine feed hub` | 0.99.10 | `tine hub verdicts` (`--json` keeps `tine-cli-feed-hub/1` under the old spelling) | 1.0 |
| `tine feed report VERDICT` | 0.99.10 | `tine hub delist-verdict VERDICT` | 1.0 |
| `tine feed export` | 0.99.10 | `tine hub export` | 1.0 |
| `tine actions ...` | 0.99.10 | `tine agent actions ...` | 1.0 |
| `tine attest ...` | 0.99.10 | `tine trust attest ...` | 1.0 |
| `tine audit ...` | 0.99.10 | `tine agent audit ...` | 1.0 |
| `tine context ...` | 0.99.10 | `tine repo context ...` | 1.0 |
| `tine experts ...` | 0.99.10 | `tine agent experts ...` | 1.0 |
| `tine hold ...` | 0.99.10 | `tine repo hold ...` | 1.0 |
| `tine keyless ...` | 0.99.10 | `tine trust keyless ...` | 1.0 |
| `tine object ...` | 0.99.10 | `tine repo object ...` | 1.0 |
| `tine op log` | 0.99.10 | `tine repo op log` | 1.0 |
| `tine op verify` | 0.99.10 | `tine repo op verify` | 1.0 |
| `tine provenance ...` | 0.99.10 | `tine trust provenance ...` | 1.0 |
| `tine proxy ...` | 0.99.10 | `tine trust proxy ...` | 1.0 |
| `tine publish ...` | 0.99.10 | `tine share publish ...` | 1.0 |
| `tine purge ...` | 0.99.10 | `tine repo storage purge ...` | 1.0 |
| `tine rebase RUN --onto-model MODEL` | 0.99.10 | `tine fork RUN --onto MODEL` (same flags, same handler and `--json`) | 1.0 |
| `tine retention ...` | 0.99.10 | `tine repo storage retention ...` | 1.0 |
| `tine scitt ...` | 0.99.10 | `tine trust scitt ...` | 1.0 |
| `tine tenant ...` | 0.99.10 | `tine share tenant ...` | 1.0 |
| `tine timestamp ...` | 0.99.10 | `tine trust timestamp ...` | 1.0 |
| `tine touched ...` | 0.99.10 | `tine agent touched ...` | 1.0 |
| `tine trust keygen` | 0.99.10 | `tine key generate` | 1.0 |
| `tine verify-report ...` | 0.99.10 | `tine trust verify-report ...` | 1.0 |
| `tine verify-tag ...` | 0.99.10 | `tine trust verify-tag ...` | 1.0 |
| `tine watch ...` | 0.99.10 | `tine repo op watch ...` | 1.0 |
| `tine who ...` | 0.99.10 | `tine agent who ...` | 1.0 |
| `tine witness ...` | 0.99.10 | `tine trust witness ...` | 1.0 |
| `tine audit-kit ...` | 0.99.10 | `tine safety audit-kit ...` | 1.0 |
| `tine auditor ...` | 0.99.10 | `tine eval auditor ...` | 1.0 |
| `tine case ...` | 0.99.10 | `tine safety case ...` | 1.0 |
| `tine compliance ...` | 0.99.10 | `tine safety compliance ...` | 1.0 |
| `tine containment ...` | 0.99.10 | `tine safety containment ...` | 1.0 |
| `tine elicit ...` | 0.99.10 | `tine study elicit ...` | 1.0 |
| `tine evaluate ...` | 0.99.10 | `tine eval score ...` | 1.0 |
| `tine experiment ...` | 0.99.10 | `tine study experiment ...` | 1.0 |
| `tine inspect ...` | 0.99.10 | `tine eval inspect ...` | 1.0 |
| `tine integrity ...` | 0.99.10 | `tine safety integrity ...` | 1.0 |
| `tine interp ...` | 0.99.10 | `tine safety interp ...` | 1.0 |
| `tine judge ...` | 0.99.10 | `tine eval judge ...` | 1.0 |
| `tine label ...` | 0.99.10 | `tine eval label ...` | 1.0 |
| `tine monitor ...` | 0.99.10 | `tine safety monitor ...` | 1.0 |
| `tine organism ...` | 0.99.10 | `tine safety organism ...` | 1.0 |
| `tine oversight ...` | 0.99.10 | `tine safety oversight ...` | 1.0 |
| `tine reproduce ...` | 0.99.10 | `tine study reproduce ...` | 1.0 |
| `tine sabotage ...` | 0.99.10 | `tine study sabotage ...` | 1.0 |
| `tine threshold ...` | 0.99.10 | `tine safety threshold ...` | 1.0 |
| `tine trends ...` | 0.99.10 | `tine study trends ...` | 1.0 |
| `tine tripwire ...` | 0.99.10 | `tine safety tripwire ...` | 1.0 |
| `tine uplift ...` | 0.99.10 | `tine study uplift ...` | 1.0 |
| `tine trust evaluate ...` | 0.99.10 | `tine eval score ...` | 1.0 |
| `tine evidence export ...` | 0.99.10 | `tine export evidence ...` | 1.0 |
| `tine view RUN` | 0.99.10 | `tine export html RUN` (same flags, handler and `--json`) | 1.0 |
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

Not deprecated: the low-level verbs `repo-show`, `repo-diff`, `repo-fork`,
`repo-resume`, `repo-search` and `repo-log` stay separate verbs with their own
`--json` schemas (low-level repository verbs; `tine help --all` lists them); they
are not folded into `show`, `diff`, `fork`, `resume`, `search` or `log`.

The `--json` schema of a deprecated spelling is keyed by the argv typed: `tine feed
hub|report|export --json` prints `tine-cli-feed-hub/1` byte for byte as before; the
canonical `tine hub verdicts|delist-verdict|export --json` prints
`tine-cli-hub-verdicts/1`.

Kept, not deprecated (CLI layout batch 3, 0.99.10): the demoted git verbs `tine
reset`, `tine branch`, `tine config`, `tine tag` and `tine cherry-pick` (canonical
`tine repo VERB`); `tine keygen` (permanent sugar over `tine key generate`);
`tine custody` (permanent, the gate hook calls `tine custody gate`); `tine why`
(permanent, IDE plugins call it; canonical `tine agent why`). `tine fork RUN --onto
MODEL` is rewritten to the `rebase` parser before parsing, so the `rebase` verb and
`fork --onto` reach one handler and print the same `--json` (`"command": "rebase"`).
The low-level `repo-show`, `repo-diff`, `repo-fork`, `repo-resume`, `repo-search`
and `repo-log` verbs are likewise not deprecated (above).

Kept, not deprecated (CLI layout batch 4, 0.99.10): `tine incident` (permanent,
the frozen `tine incident record` argv; canonical `tine safety incident`); `tine bom
export` (permanent, frozen in FREEZE.md; canonical `tine export bom`); `tine evidence
report`; `tine issue` (stays top-level); `tine dataset`. Frozen `--json` schemas and
error codes are tied to the argv, so the old and the group spelling reach one handler
and print the same document. The low-level `repo-show`, `repo-diff`, `repo-fork`,
`repo-resume`, `repo-search` and `repo-log` verbs stay separate hidden verbs with
their own schemas: they are not folded and not deprecated.

Kept, not deprecated (CLI layout batch 5, 0.99.10): `tine repo-show`, `repo-diff`,
`repo-fork`, `repo-resume`, `repo-search`, `repo-log` and `repo-verify`. Their
canonical spelling is now `tine repo show|diff|fork|resume|search|log|verify`,
hidden members of `tine repo` that only `tine help --all` lists. They stay separate
verbs with their own flags and `--json` schemas (not folded into the plain verbs),
and the `repo-*` spellings print no notice and are not removed at 1.0. Batch 5 adds
no new deprecation; `tine --help` lists the porcelain first, then the groups.

## 9. Release notes

Every release's CHANGELOG has a **Compatibility** section. It lists any new
deprecation (with the release that may remove it), any change in canonical
bytes, any exit code that became more specific, and any pinned 0.34 peer gap
that was added or closed.
