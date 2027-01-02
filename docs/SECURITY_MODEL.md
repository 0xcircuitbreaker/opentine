# OpenTine Security Model

> The byte-level rules behind everything below — the signed views, domain
> prefixes, verdict vocabulary, and both canonical forms — are specified in
> **[SPEC.md](SPEC.md)**.

OpenTine is local-first provenance tooling. It records agent activity and can invoke tools or external harnesses, but those execution paths are intentionally gated by explicit policies.

## Default Posture

- Filesystem tools are constrained to configured roots, use `Path.relative_to` checks, deny symlinks by default, cap file size, and require explicit write roots. A write never lands inside a `.git` directory (any case, or a `.git` file), because git executes commands named in repository configuration and hooks; and never through a hard-linked file, whose other names need not be inside the root. The checked path is the one opened: on POSIX the tool reaches it from the root one component at a time (`dir_fd` with `O_NOFOLLOW`), so a directory swapped for a symlink after the check is refused rather than followed, and a FIFO swapped in for a file fails instead of blocking; elsewhere (Windows) the opened handle must still be the file the path names, and a write truncates only after that check. The checks are by path: a concurrent process that renames real directories inside the workspace is outside this model.
- Network tools allow HTTPS by default, block private, loopback, link-local,
  reserved, and multicast hosts unless policy opts in — including an IPv6 address
  that embeds one (NAT64 `64:ff9b::/96`, IPv4-compatible `::/96`, 6to4, IPv4-mapped)
  and deprecated site-local `fec0::/10`; multicast and reserved IPv6 (the SIIT
  form `::ffff:0:a9fe:a9fe` of the metadata address included) are refused — and
  stream responses under the configured body-size limit. Only text charsets are
  honoured when decoding a response (a server-chosen `punycode`, `idna`, `utf-7`,
  `unicode_escape` or `rot13` is read as UTF-8). Visible-text extraction is
  linear on malformed markup rather than applying unbounded backtracking
  expressions.
- Shell execution is disabled unless a `ShellPolicy` enables it. Enabled shell calls are parsed to argv arrays, executable allowlists can be enforced, environment inheritance is off by default, and output is capped. **An allowlist decides which program starts, not what it does**: an allowlisted interpreter, test runner or build tool (`python`, `pytest`, `npm`, `make`) is arbitrary code execution by design. For common tools (`find`, `sed`, `tar`, `sort`, `split`, `rg`, …) options that start another program are refused, and so is a path outside the shell root, attached to its option (`-o../f`) or not. A `sed` script is read as sed reads it, and a script file (`-f`) is refused. That check is a second line: only the OS sandbox (`ShellPolicy(sandbox="auto")`; the default is `"none"`) holds for a program the check does not know. `git` has the full check: when it is allowlisted, the shell tool runs only a fixed set of read-mostly subcommands, each with an allowlist of exact options (abbreviations are refused), and keeps every path git is told to use (`-C`, file options, init/clone directories, and every positional of a local subcommand, resolved from the directory git actually runs in) inside the shell root; pathspec magic and `--pathspec-from-file` are refused. When the shell root is a subdirectory of a larger repository, forms that act on the whole work tree without a pathspec (`reset --hard`, `commit -a`, `add -A`, `stash`, `merge`, `pull`, `switch`, branch `checkout`) are refused too. Network subcommands (`git_network`) and subcommands that write files themselves (`git_write_out`) need an explicit policy opt-in, and remotes must be https/ssh URLs or remote names. Every git OpenTine starts — the shell tool's and `code_manifest`'s — runs without `GIT_*`/pager/editor variables, with hooks, the pager, external diff, lazy fetches and every transport (except opted-in https/ssh) disabled, fsmonitor off and `safe.bareRepository=explicit`. A program the repository's own `.git/config` names (a `filter`, `diff`, `merge` or `gpg` driver, `core.sshCommand`, a credential helper) is overridden, so a git-lfs filter set only there is not applied; what you set globally still runs. A repository whose configuration cannot be read or overridden is refused. `git-*` helpers and `scalar` are refused, and allowlist entries are resolved to absolute programs when the command runs. The fs tool refuses `.git` under its Windows and HFS+ aliases too (`.git.`, `GIT~1`, NTFS streams, ignorable code points).
- **OS sandbox for the shell tool (0.41, X5 OS level).** `ShellPolicy(sandbox=...)` makes the operating system enforce what the argument policy checks, so a bypassed argument check (`find . -exec touch pwned ;`) still fails. Backends: `bwrap` (read-only bind of `/`, read-write bind of the policy root only, new PID/IPC/UTS namespaces, a new network namespace unless `sandbox_network=True`, `--die-with-parent`, `--new-session`; stacked with Landlock when the kernel has it); `landlock` (Linux >= 5.13, applied by a stdlib-only launcher before `execve`: read anywhere, write only beneath the root and `/dev/null`, execute only the allow-listed binaries and the dynamic loader, no TCP bind/connect from ABI 4, abstract-socket and signal scoping from ABI 6); `sandbox-exec` (macOS, a generated deny-default SBPL profile: read anywhere, write beneath the root, exec of allow-listed binaries, network only when allowed); `oci` (podman or docker with `ShellPolicy.sandbox_image`, the root bind-mounted read-write, `--read-only`, `--network none`, `--cap-drop ALL`, `no-new-privileges`). `auto` picks bwrap, then landlock, then sandbox-exec; OCI is never auto-selected because it needs an image. A named backend that is missing, or `auto` with nothing available (Windows today), is a clear error and the command does not run; only `sandbox="none"`, the default for compatibility, runs unsandboxed. Limits: Landlock does not cover UDP or reads (files the user can read stay readable), and it denies `/tmp` writes and helper programs an allow-listed tool execs itself (git's `git-*` helpers, a script's shebang interpreter); the OCI backend passes the scrubbed environment as `-e` arguments, visible in the local process list.
- An inherited environment is scrubbed by name (`*KEY*`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*PASSPHRASE*`, `*_PWD`, `*_PW`, `*PASS`, `*_PAT`, `*_DSN`, `*SESSION` — `BW_SESSION`, `OP_SESSION_*` —, `*MNEMONIC*`, `*SEED_PHRASE*`, `*WEBHOOK*`, `*CONNECTION_STRING*`, `*PRIVATE*`, `*HEADERS*` — `OPENAI_CUSTOM_HEADERS`, `ANTHROPIC_CUSTOM_HEADERS`, `OTEL_EXPORTER_OTLP_*HEADERS` —, …) **and by value**: a variable holding a vendor token shape, a URL with a password, a credential header (`Authorization:`, `X-Api-Key=`, `Bearer …`), a connection string carrying `password=`/`pwd=`/`token=` (ADO.NET, ODBC, JDBC), or a private key is dropped whatever it is called; `ConnectionStrings__*` and `*CONNECTIONSTRING*` names are dropped too.
- Python execution is disabled unless a `PythonPolicy` enables it. Enabled snippets run in a subprocess with a scrubbed environment by default and capped output. The built-in tool provides only the `subprocess` isolation backend; a policy naming any other (`external`, `gvisor`) is refused rather than run unisolated. Snippets run in Python's isolated mode (`-I -X utf8`): the host's `PYTHON*` variables and user site-packages do not apply even when the environment is inherited, and output is UTF-8 on every platform. On Linux every bounded tool command (shell, python, `code_manifest`'s git) runs under a child-subreaper supervisor, so a descendant that leaves the process group (`setsid`) is still killed on exit and on timeout, and after each command OpenTine also kills every process still carrying the run's `OPENTINE_TOOL_SCOPE` marker. This cleans up runaway and leftover processes; it does not contain an adversarial process running as the same user, which can read OpenTine's own `/proc` entries, kill or impersonate the supervisor, and drop the marker. Real isolation needs a container or cgroups — this is resource containment, not an OS sandbox. macOS and the BSDs have no subreaper, and there the process-group kill is the boundary.
- An agent run's tool calls are budgeted one by one: `max_steps`, `max_duration`, `max_cost` and `max_usage` are checked before every call in a batch, and calls past the budget are answered "not executed: run budget exhausted" without running, so the model cannot choose the size of the overshoot.
- External CLI harnesses do not inherit the parent environment by default.
  `--harness-login-env` passes only login/config variables plus explicitly allowed
  names. Harness subprocesses have configurable wall-time, total-output, line-size,
  and parsed-event ceilings and clean up their owned process group or Job Object on
  completion and errors. This is resource containment, not an OS sandbox.
  A text-mode agent CLI's stdout is the model's prose, so it is recorded as text:
  a JSON-shaped line is an event only when the command asks the CLI for JSON
  output — the *last* `--output-format` / `--format` / `-o` / `--output` /
  `--mode` value, or `--json` (each harness names its own options: Codex's `-o`
  is its last-message file, so only `--json` counts there); a bare `json` word
  or another `--x=json` option does not count, and this holds for `claude-code`
  too — and a currency amount in
  free text is booked only for an operator-written `generic` command. stderr is
  read on its own pipe and recorded as text, never as events or cost. Harness
  text output is masked across lines from a private-key `BEGIN` marker to its
  `END` before it is parsed or stored — bodies printed with line numbers,
  quoted, bulleted or indented included — and a failing run's output tail is
  redacted before it is cut. A line that is a JSON document (a JSON-mode CLI's
  own event) is never truncated as text, so a marker in a model's answer
  cannot cut the event short and erase its usage, cost or tool calls; instead
  private-key blocks inside its string values and object keys are masked —
  the whole span from `BEGIN` to the nearest `END`, or to the end of the string,
  becomes `[REDACTED PRIVATE KEY]`, so the marker is never cut on its own and the
  record is never less redacted than the scrubber would leave the raw text — and
  the event re-serialized before the line is buffered, parsed or recorded. Raw
  key lines are tested after stripping diff, `cat -A`, source-literal, comment
  (`#`, `//`, `;`), terminal-colour and table-border decoration, and the joined
  output kept for the done step retains each raw `BEGIN`/`END` marker line, so
  the record's scrubber still removes the whole block there. A pretty-printed `--json` envelope is masked member by member so
  it still parses (cost, usage and budgets kept); one that still fails to parse
  is recorded as an error step. An event nested past the 512-level limit is
  recorded as masked text. An unterminated marker masks only the key material
  after it (base64 body and PEM headers), never the prose, commands or later
  events that follow. A block opened in one streamed JSON delta follows that
  string's path (`content`, `event.delta.text`) into the next deltas of the
  same message and content block while they are still key-shaped (at most
  64 KiB), until `END`; whole events never inherit it. A marker split across
  deltas is joined through a short carry, so a key streamed in pieces is
  masked whole. A key printed base64-wrapped (`base64 id_rsa`, any
  wrap width or one line) is recognised by decoding its first line to a
  `BEGIN … PRIVATE KEY` marker; that line and the base64 lines after it are
  masked, on stdout and stderr alike. PuTTY key files (from the
  `PuTTY-User-Key-File-N` header to `Private-MAC`) and RFC 4716
  `---- BEGIN SSH2 … PRIVATE KEY ----` blocks are masked the same way as PEM
  ones. Masking is linear in the line. A
  malformed CLI event (an odd `type`, a non-list `tool_calls`, a non-numeric
  negative or out-of-range cost, a number too large for a float) is recorded
  with the figure ignored and a `meter_warning`,
  never ending the run, so later events and the closing cost are kept.
  On Windows a `.bat`/`.cmd` program runs through `cmd.exe`, which re-parses its
  command line (the BatBadBut class), so a harness or shell-tool launch of a
  batch file refuses any argument holding `" % ! ^ & | < >` or a line break.

Built-in tool schemas expose only task inputs. Filesystem roots, network and
execution policies, timeouts, allowlists, and output ceilings are host-owned
configuration; undeclared model arguments are rejected at runtime. Registering
`shell.run` or `python.execute` directly therefore remains disabled. To enable
one, register a small application wrapper that binds an explicit policy instead
of accepting policy values from a model call. An enabled shell or Python call
that times out has its process group (a Job Object on Windows) ended, and returns only
bounded partial output, with space kept for stderr.

Configured model/provider endpoints are trusted peers. Native SDKs and the
OpenAI-compatible transport may buffer or decompress complete responses or
individual stream events before OpenTine applies its retained-content limits.
An arbitrary or attacker-controlled `base_url` can therefore exhaust client
memory. Compatible endpoints disable ambient proxies and redirects, but those
controls are not a response-size guarantee. No adapter follows a redirect: httpx
strips only `Authorization` when a redirect changes origin, so the Anthropic
(`x-api-key`) and Google (`x-goog-api-key`) SDKs would otherwise hand the key to
the redirect target; a redirect is reported as an error instead.

No adapter sends an API key over cleartext `http://` to a host other than
loopback (`localhost`, `127.0.0.0/8`, `::1`) unless the caller opts in with
`allow_insecure=True` or `OPENTINE_ALLOW_INSECURE_ENDPOINTS=1`; a local
server's placeholder key is exempt. The key checked is the key sent: the Google
adapter resolves `api_key`, `GOOGLE_API_KEY` and `GEMINI_API_KEY` as its SDK
does, the Anthropic adapter checks `ANTHROPIC_AUTH_TOKEN` as well as the API
key, and both pass the resolved credentials explicitly. `OLLAMA_API_KEY` is
sent only to `ollama.com`. An explicit non-Anthropic `base_url` never receives
`ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN`: it gets an explicit key or
`ANTHROPIC_COMPAT_API_KEY` (a placeholder otherwise), and the SDK is handed both
auth headers so it cannot read them from the environment. A hosted preset's key
(`GROQ_API_KEY`, …) never follows `--base-url` to another host: `--base-url`
on a hosted preset needs `--api-key-env`. `ANTHROPIC_BASE_URL` set in the
environment keeps the SDK's behaviour, as the operator's own pairing of
endpoint and key. The same holds for the headers the SDKs read from the
environment: `ANTHROPIC_CUSTOM_HEADERS`, `OPENAI_CUSTOM_HEADERS`,
`OPENAI_ORG_ID` and `OPENAI_PROJECT_ID` are cancelled on every client aimed at a
compatible, hosted-vendor or local endpoint, and where they are sent (the
first-party API or the operator's `*_BASE_URL` gateway) their values follow the
cleartext rule for keys. Post-hoc pricing books a call `unmetered` only for a
local provider, a model without a `:cloud` / `-cloud` tag and a capture that
recorded no other verdict; an imported trace's provider label never makes a
call free.

Pricing decides cost budgets, so its layers are trusted deliberately. The bundled catalog is signed; `tine pricing update` installs only a catalog signed by a trusted release key, and refuses one older (`generated_at`) than the bundled snapshot or the catalog it would replace, or dated more than a day ahead, so prices cannot be rolled back or frozen. It writes `pricing-signed.json` and never an unsigned catalog of yours; a signed user catalog older than the bundled one is skipped at load. That covers a signed workspace overlay too: it applies only when it is not older than the newest signed catalog already in use (bundled or installed), because every release catalog ever shipped still verifies under the release key; a skipped one is reported on stderr. Two different catalogs signed with the same `generated_at` cannot be ordered, so neither replaces the other, at load or at `tine pricing update`. A workspace overlay (`./.tine/pricing.json`, read from the current directory) applies only when validly signed or when the operator sets `OPENTINE_TRUST_WORKSPACE_PRICING=1`; otherwise it is ignored with a note on stderr, because an unsigned overlay from a cloned project could price every model at $0 and disarm `max_cost`. Since 0.12 a catalog signature is domain-separated: the `ed25519/opentine.pricing-catalog.v2` scheme signs `opentine.pricing-catalog.v2:` followed by the canonical body, so it cannot be lifted to or from an artifact or attestation signature. A v1 (`ed25519`, unprefixed) signature is accepted only from the existing release key and only for a catalog generated before 2026-11-01. A catalog signature has exactly `algorithm`, `key_id` and `value` (short strings); any other field is refused, and run provenance copies only those three.

## Redaction

Saved v2 files and v3 structured objects use typed/path-aware credential names
such as `api_key`, `accessToken`, `passwords`, `client_secret`, scoped
authorization/cookie fields, and private keys. Acronym/camel/plural forms and
bare-token line/pair/HAR header captures are normalized. A numeric counter such
as `input_tokens` or a numeric direct field named `token` is retained.

A host can name more secret fields: `RedactionPolicy(extra_secret_keys=…)` in
the `PolicySet` an `Agent` runs under is recorded in `run.policies`, and every
writer of that run (`Run.save`, autosave, `Repo.put_run`) redacts those names
with the built-in ones (`repo migrate --to-v3` included). A name the run format itself uses — or its singular, which the walk would also match — is refused, and
redaction cannot be turned off (`redact_secrets` must be `True`). In a
recorded command, the element after a credential flag (`--password`,
`--token`, `--api-key`, …) is redacted as `--password=…` always was, and so are the
password after `-u user:`, `--user` and `--proxy-user`, and the value of `sshpass -p`,
`redis-cli -a`, `docker login -p` and `mysql -pPW`. The same holds for any argument list
in a recorded step.
Lowercase hex of 32 characters or more is redacted under a name that says credential
(`token:`, `SERVICE_KEY=`), and kept under a bare `key`, a public key, a digest or a page
token. A key with no fixed prefix in free text (an AWS secret access key, a hex key) has
nothing to recognise it by and is kept.
Credential-shaped UTF-8 assignments, bearer values, PEM private keys, PuTTY
(`.ppk`) and RFC 4716 SSH2 private keys, and common
header captures are also scrubbed from raw v3 blobs. The free-text scrubber knows
vendor token shapes (OpenAI, Anthropic, xAI `xai-`, Groq `gsk_`, Replicate
`r8_`, Perplexity `pplx-`, Google `AIza` / `ya29.` / `GOCSPX-`, GitHub, every
GitLab prefix, Slack including `xapp-` / `xoxe`, Stripe including `whsec_`,
Hugging Face, npm, PyPI, AWS, JWTs and, since the hardening release after 0.99.19, Tavily,
Fireworks, Cerebras, NVIDIA, ElevenLabs, Amazon Bedrock, Figma, Airtable, PlanetScale,
Neon, Fly.io, Sourcegraph, PostHog, Resend, Mapbox secret tokens, Firecrawl, Bitbucket,
RubyGems, crates.io, Artifactory, Pulumi, Prefect, Vault batch tokens and others; `tine
redact rules --json` lists every prefix), the CLI and file forms secrets travel in
(`curl -u user:PW`, `sshpass -p PW`, `https://TOKEN@host`, `mysql -pPW`, `redis-cli -a PW`, `docker login -p PW`, a
`.netrc` `password`, a docker `"auth"` blob, `<password>` in XML, a URL password
containing `/`, a base64-wrapped PEM private key (every wrapped line of the
block, on real lines or as `\n` escapes inside a JSON string; an undecodable
block is redacted, a wrapped certificate kept), `key=` / `auth=` / `code=` and
other secret query parameters), and an `Authorization`, `Proxy-Authorization`,
`Cookie` or `Set-Cookie` header anywhere in a line. `*_PWD`, `*_PW`,
`*_STORAGE_KEY` and `client-key-data` names are redacted by field; `*_PW`
and `REDISCLI_AUTH` assignments are redacted in command text too, quoted, bare
or as a flag (`--db-pwd x`), whatever the value looks like; only a dotted host
glued to a port (`example.pw:8443/api`) is left alone. A `.netrc` password is
redacted whole — unquoted through `,` `;` `]` `}`, quoted to its own closing
quote (escapes included); on a `password` line of its own a quoted value must
end the line, so prose after a quoted word is kept. Quoted CLI passwords
(`mysql -p'x'`, `redis-cli -a "x"`, `docker login -p 'x'`, `curl -u 'u:p'`) are
redacted with their quotes kept; `mysql -P<port>` is a port. The byte scan is
authoritative for every blob, JSON included, so credentials split across JSON
strings (header `name`/`value` objects in either order, `[name, value]` pairs,
`"password": …` members) are redacted as before. When a JSON (or JSON Lines)
blob's scanned bytes no longer have its original structure (an escaped quote or
a separator eaten, member names made alike), it is rebuilt from the original
bytes instead: each step of the scan is run over the document on its own, and
any string, number or literal some step would remove bytes from is replaced
whole — a string by its own scan as decoded text only when no word the byte scan
removes from it survives there, otherwise by `"[REDACTED]"` — and the rebuilt
document is checked the same way.
So nothing the scan would remove survives and a valid document stays valid, at
the cost of redacting a whole string where the scan would have cut part of it.
Strings containing JSON escapes are additionally scanned as decoded text, so a
secret hidden behind `\n` or `\"` is seen; that rescan starts from the scan's
output and is checked against the original string's own decoded scan. Private-key
blocks are replaced before every other pattern, so no value pattern can eat a
BEGIN marker, and no bounded value ends inside a multi-byte character. A
byte-order mark, `NaN`/`Infinity` and scalar-first JSON Lines are handled the
same way. Bytes that were not redacted —
numbers, escapes, lone surrogates, whitespace — are copied verbatim: a clean blob
keeps its bytes and content address, and member names that redact alike are kept
distinct (`#2`). Every step of this is linear in the blob's size: removed words are checked in one pass and a byte-order mark is stripped at most once. A blob over 32 MiB, or one that is not a JSON document or JSON
Lines, keeps the byte scan's output, which can still break JSON in rare shapes.
`tine export` applies the writer's full redaction — field names and the run's
own `extra_secret_keys` — before it builds spans, so a `.tine` written by an
older release cannot carry a name-keyed secret to a file or collector.

A PEM private-key marker without a matching end marker is redacted by scanning
forward for key material only, so the scan removes the key without taking
surrounding diagnostics with it. When the marker's own line also carries text
that is not key material, only a single leading base64 run of at least 40
characters is consumed and the rest of the line is preserved; a shorter run is
prose, not a key, and nothing after the marker is removed. Scanning past that
line stops at the first blank or non-base64 line. A PEM block embedded inside
JSON is still redacted even though its line breaks are `\n` escape sequences, and
a truncated passphrase-encrypted key is redacted through its RFC 1421
`Proc-Type`/`DEK-Info` headers and the single blank line that closes them, rather
than stopping at that blank line and emitting the body verbatim.

V3 redaction happens before canonicalization and hashing, so an object ID always
identifies the redacted bytes actually stored. V2 keeps its released identity
semantics; see the documented limitation in `TINE_FORMAT.md`.

This is a best-effort safety layer, not a proof that arbitrary sensitive data cannot appear in free-form model text or tool output. Review artifacts before sharing them outside a trusted boundary.

`Repo.put(..., redact=False)` is a deliberate low-level escape hatch for already
sanitized or byte-exact data. V2 migration uses it for the required legacy blob,
which preserves the original bytes and may therefore preserve secrets. Treat
legacy blobs as sensitive and do not push them before review.

## Integrity (checksum)

`Run.save()` writes a SHA-256 digest to `metadata.integrity`. `Run.verify_integrity(...)` and `tine verify <run.tine>` recompute the digest and report missing, malformed, or mismatched metadata.

The digest covers the redacted artifact body outside the `metadata` object. It detects accidental corruption and many body edits, but it is **not** tamper-proof: anyone who can edit the file can recompute the digest. For tamper-evidence against an adversary, sign the artifact.

## Signing (`tine-sig/2`)

`tine trust sign` / `Run.save(sign_key=...)` adds a signature at `metadata.integrity.signature`. It commits to a single canonical *signed view* recomputed from the artifact's content — not to the stored digest — so a body edit plus a digest rewrite still fails verification. Which parts of the artifact that view covers is the **scheme**, recorded in the signature block:

- **`tine-sig/2`** (0.7.1+, what new signatures use): the whole body, the signature header, and **every `metadata` key except `metadata.integrity`** — including `tags`, `fork_reason`, and any key an application sets. `integrity` is excluded because it holds the signature block itself.
- **`tine-sig/1`** (0.3.0–0.7.0): the whole body, the header, and an **allowlist** of eleven metadata keys — `model_info`, `system_prompt`, `user_prompt`, `forked_from`, `fork_point`, `warnings`, `replay`, `context`, `next_harness`, `migration`, `fork`. Everything else in `metadata`, `tags` included, was unauthenticated: it could be rewritten and the signature still verified.

This build still verifies `tine-sig/1` blocks, unchanged and under their own narrower view. That scope is frozen rather than corrected: re-scoping it would flip genuine already-published signatures to a false *mismatch*. So a v1-signed artifact keeps its original guarantee — **re-sign it to gain v2's metadata coverage**. An older OpenTine reading a v2 artifact reports `unsupported signature scheme` rather than guessing.

The **integrity digest is unchanged and still excludes the whole `metadata` object.** That is not a hole in authenticity: the digest is unkeyed, so anyone who can edit the file can recompute it — it means "consistent", not "genuine". Authenticity of metadata comes from the v2 signature. On an *unsigned* artifact, a metadata edit still leaves `Run.verify_integrity` reporting success, exactly as a body edit with a recomputed digest does.

Signing is always an explicit act: any plain re-save — including `tine tag`, which rewrites the artifact — **removes** the signature block rather than re-attaching a signature the current writer did not produce. `tine tag` says so when it does this. Under v2 a re-tag is also a real content change, so an out-of-band edit to `tags` now reports *mismatch*: re-run `tine trust sign` afterwards, and treat "no signature" as a state to check for, not merely "mismatch".

- **HMAC-SHA256** (stdlib, no extra dependency): shared-secret authenticity. Keys shorter than 16 bytes are refused, and a key that looks guessable (under about 128 bits by an alphabet × length estimate — `passwordpassword` is about 75) is announced on stderr; `tine key generate --hmac --output FILE` writes 32 random bytes as hex. Keys come from `--key-env` or `--key-file`; they are never written into the artifact. A public key is never HMAC material: `--key-file` refuses a `*.pub` file or a PEM/OpenSSH public key, since the public half as the shared secret would let anyone sign. A key file readable by group or others is announced (POSIX).
- **Ed25519**: public-key signatures. Verifying against the artifact's own embedded key is reported as `verified-tofu` (trust-on-first-use) — the key is self-asserted, not authenticated. Every Ed25519 verdict names its key by fingerprint (`sha256:` + the SHA-256 of the raw 32 bytes), and `--pin FINGERPRINT` (repeatable; the full digest) turns trust-on-first-use into a check against keys the operator chose: a pinned key is `verified`, any other `mismatch`. A small-order public key — which verifies a crafted signature over every message under OpenSSL's cofactorless check — or a non-canonical encoding of one is refused as `error` wherever a key is trusted. `tine key generate` writes the private key to `--output` (mode 0600) and prints it only with `--stdout`.
- `tine verify` is **fail-closed**: supplying any key (`--key-env`/`--key-file`/`--pubkey`), `--trust-embedded-key`, `--pin`, or `--require-signature` makes an unsigned, unsupported, or mismatched artifact exit non-zero. `--trust-embedded-key` is itself a request to check authenticity, so it arms the check exactly as a supplied key does. Without any of them, `tine verify` checks the digest only — and on a signed artifact says *signature present but NOT checked* (JSON `signature_present: true`, `signature_checked: false`) rather than letting an `OK` read as "authentic".

What a valid signature **does** prove: the signed view for the block's own scheme — the body plus all metadata under `tine-sig/2`, the body plus the allowlist under `tine-sig/1` — has not changed since signing by a holder of the key.

What it does **not** prove:
- HMAC is symmetric — it gives intra-group authenticity, **not** non-repudiation; anyone with the shared key could have produced it.
- The `signer` label and an embedded Ed25519 key are self-asserted; OpenTine has no key→identity binding, PKI, or revocation.
- A *stripped* signature is byte-indistinguishable from a never-signed artifact, so the file alone cannot prove it *should* be signed — establish that expectation out of band.
- It does not prove the artifact was integrity-clean when it was signed. `tine trust sign` refuses an artifact whose stored digest does not match its body, but `--force` waives that refusal, so a signature records what the signer accepted rather than that the signer checked it.
- Signing provides no confidentiality (artifacts are not encrypted).

## Attestation signing (`tine-attest/1`)

A v3 `attestation` is the object that says *someone approved this run*. Through 0.8.1 its `signer` was a bare label: anyone who could write to the repository could write `signer: security-team`, and nothing could tell. From 0.9.0 an attestation can be **signed**, with the same algorithms, key flags and verdicts as artifact signing.

`tine trust attest` / `tine eval score` / `Repo.attest(..., key=...)` store a signature block at the attestation payload's `signature` key. The block commits to a canonical *signed view* of the attestation, recomputed from the stored object at verification time:

- **covered:** every payload key except `signature` — `target_id` (which run), `claim` (what is asserted), `signer` (whose assertion), `evidence_ids` (what backs it), and any field a later writer adds — plus the signature header (`alg`, `key_id`, `scheme`, `signed_at`, `signer`). Editing the claim, retargeting the approval at another run, renaming the signer, adding or dropping evidence, or downgrading the algorithm all report **mismatch**.
- **excluded:** the signature `value` itself (it is what is being computed; the rest of the block is inside the view), and the object id and envelope. The oid is the digest of the stored payload *including* the signature, so it cannot be signed — and needs no coverage, because content addressing already makes payload → oid tamper-evident and the payload is signed in full.
- The body signed is the payload **as stored**, i.e. after `Repo.put`'s credential redaction, so a claim containing an `api_key` field is signed in the redacted form every reader sees.
- The domain-separation prefix (`opentine.attestation.v1:`) differs from the artifact prefix (`opentine.signature.v1:`), so no signature can be lifted between the two families, and the scheme string is inside the signed header, so a future `tine-attest/2` cannot be confused with a v1 message.

`tine repo verify <attestation-oid | run-ref-or-oid>` checks one attestation, or every attestation targeting a run. It reports the **same verdicts** as `tine verify`: `verified`, `verified-tofu` (Ed25519 trust-on-first-use against the block's own embedded key — self-asserted, not authenticated), `unsigned`, `no-key`, `mismatch`, `error`. Only the first two are a pass. It is fail-closed in the same way: supplying any key (`--key-env`/`--key-file`/`--pubkey`), `--trust-embedded-key`, `--pin`, or `--require-signature` arms the check and exits non-zero unless every attestation verified; `--require-signature` also refuses a run carrying *no* attestation, because "nothing to check" is not a valid signature. With nothing armed the verb is a report and exits 0 — an unarmed check has verified nothing and must not look like it has. Each Ed25519 row carries its `key_fingerprint`, and `--pin` works as on `tine verify`.

Signing is **opt-in and additive**, and that is a compatibility guarantee, not a default: an attestation written without a key is byte-identical to what 0.3.0–0.8.1 wrote (`"signature": null`), keeps its object id, loads out of any released repository, `fsck`s clean, and verifies as **`unsigned`** — never as `verified`. `signed_at` is not auto-stamped: an attestation's oid stays a function of its content, so a timestamp is supplied deliberately (`Repo.attest(..., signed_at=...)`) rather than making every re-attestation a new object.

What a valid attestation signature proves: the target, claim, signer, evidence and header have not changed since a holder of the key signed them. What it does **not** prove is what artifact signing does not prove either — HMAC is symmetric (intra-group authenticity, not non-repudiation), the `signer` label and an embedded Ed25519 key are self-asserted with no key→identity binding, revocation or PKI, and a *stripped* signature is indistinguishable from a never-signed attestation, so "this repository's approvals must be signed" is an expectation to enforce out of band (`tine repo verify --require-signature` is how you enforce it in CI).

**An attestation covers its claim, not the run's metadata.** A run's metadata and tags live in its mutable `annotations/<digest>` chain, which `load_run` merges in; they are not part of the run object an attestation names, so a signed approval says nothing about them, and they can change after it was signed. Gate on what the attestation's `claim` says, and treat run metadata and tags as unsigned labels.

**Gate on the claim, not on the run.** Unscoped, every attestation on the run must verify — so a single unsigned note from any writer blocks the gate, and a verified *rejection* passed exactly as an approval did, because the check never looked at what was signed. `--signer NAME` (repeatable) and `--claim JSON` (the attestation's claim must contain these keys with these values) select the attestations a gate is about; it then passes when at least one selected attestation verifies, and the others are reported but neither pass nor block it. Either flag arms the check. A release gate should be scoped: `tine repo verify heads/main --pubkey release.pub --signer security-team --claim '{"result": "pass"}'`. Every row carries its `claim`.

**One signature, one object.** A signature block is accepted only in the exact form `tine trust attest` writes: the header keys, the lowercase-hex `value`, and — for Ed25519 — the lowercase-hex `public_key`, which must be the key that verified. An extra key, re-cased hex, or another embedded key is `error`/`mismatch`, so one signature cannot mint several attestation ids. A block with a `null` field, or an Ed25519 block without its own lowercase-hex `public_key`, is malformed whichever key checks it. `verify_attestation` (and `tine verify`'s library half) accepts exactly one of `hmac_key`, `public_key`, `trust_embedded`; given several, the block's own `alg` would pick which of the caller's keys is trusted.

MCP's `attest_run` and `evaluate_run` deliberately take **no** key options: an MCP client is acting on run content it just read, and untrusted text must not be able to sign as an operator. Signing is an operator-surface capability only. Since 0.99.11 they also take no signer: every attestation they write names the server's own identity (`register_repository_tools(identity=...)`, else `OPENTINE_MCP_IDENTITY`, else `opentine-mcp`), and a caller's `signer`/`evaluator` argument is ignored. Claims of kind `approval`, `promotion` or `admission` are refused with `mcp.claim-refused`.

## in-toto attestations (DSSE, 0.15)

`tine export RUN --format intoto` signs an in-toto Statement v1 in a DSSE envelope with an Ed25519 key (`--key-file` or `--agent NAME`); there is no unsigned or HMAC form. The signature covers the DSSE pre-authentication encoding (`DSSEv1 <len> application/vnd.in-toto+json <len> <body>`), so it cannot be lifted to or from an artifact (`opentine.signature.v1:`) or attestation (`opentine.attestation.v1:`) signature. The subject is the run artifact's sha256 integrity digest; export refuses a run that fails its integrity check.

The predicate is **content-free provenance**: identifiers, counts, model/provider names, lineage ids and usage totals. Prompts, completions and tool payloads are never included, and every string goes through the writer's redaction, so an attestation can be published where the run cannot.

`tine verify RUN --attestation FILE` is fail-closed: it exits 1 unless a signature verifies under `--pubkey`, a `--pin` match, or `--trust-embedded-key` (`verified-tofu`), **and** the run's recomputed digest equals the subject. Giving no key is a refusal, not a report. HMAC flags are refused. The `keyid` is a `did:key` derived from the signing key; it is self-asserted, like an embedded key, and proves nothing about who holds the key until that key is pinned. A valid envelope proves the statement is unchanged since a key holder signed it and that it names these exact run bytes. It does not prove that the run's metadata is true.

**Transparency-log receipts.** `--rekor [URL]` (default `https://rekor.sigstore.dev`) logs the envelope as a Rekor `dsse` 0.0.1 entry and writes a Sigstore bundle v0.3 (`application/vnd.dev.sigstore.bundle.v0.3+json`) holding the envelope, the key hint and the receipt. Nothing from the log is trusted at export time. `tine verify --attestation FILE --rekor-key FILE` checks the receipt offline: the SET (the log's ECDSA P-256 signature over the canonical `{body, integratedTime, logID, logIndex}`), the `logID` against the supplied key, the RFC 6962 inclusion proof against `rootHash`, the signed checkpoint naming that root, and that the logged body has this envelope's payload hash, signatures and signing key. opentine ships no Rekor key. Fetch it out of band (`curl https://rekor.sigstore.dev/api/v1/log/publicKey`, or from Sigstore's TUF `trusted_root.json`) and pin it. Without `--rekor-key`, a receipt is reported as `unchecked`. `--require-receipt` fails closed on `absent`, `no-key` or `invalid`. A receipt proves that the log saw this envelope at `integratedTime`. It says nothing about who holds the key.

**Keyless (Fulcio).** `--keyless` signs with an ephemeral ECDSA P-256 key, which a Fulcio v2 certificate binds to an OIDC identity (`--identity-token`, `SIGSTORE_ID_TOKEN`, or the GitHub Actions ambient token for audience `sigstore`). It always logs to Rekor. The token is sent only in the Fulcio request body. It is never printed or written, and it is scrubbed from errors. A keyless bundle verifies only with `--cert-identity` (exact SAN match), `--cert-oidc-issuer` (extension 1.3.6.1.4.1.57264.1.8, or legacy .1.1), `--fulcio-root` (PEM file with the Fulcio root and intermediates; the chain must end at a self-signed certificate in that file) and `--rekor-key`. The receipt must verify, the certificate must be a code-signing certificate, and every certificate on the chain must be valid at the logged `integratedTime`. Since 0.18, `--ct-key FILE` (repeatable; one PEM file may hold several log keys) also demands Certificate Transparency: at least one SCT embedded in the leaf (RFC 6962 extension 1.3.6.1.4.1.11129.2.4.2) must come from a log whose id (SHA-256 of its DER SubjectPublicKeyInfo) matches a given key, verify over the RFC 6962 precertificate struct (the leaf TBS without the SCT extension, plus the SHA-256 of the issuing certificate's key from `--fulcio-root`), and carry a timestamp inside the leaf's validity window; otherwise verification fails closed. `--require-sct` states that demand explicitly and is a usage error without `--ct-key`. Both are refused without `--attestation` and for a key-signed attestation. Without `--ct-key`, SCTs are not checked (the 0.15 behaviour).

**Sigstore trusted root and TUF (0.18).** `--trusted-root FILE` reads a Sigstore `trusted_root.json` (media type `application/vnd.dev.sigstore.trustedroot+json;version=0.1`) in place of `--rekor-key`, `--fulcio-root` and `--ct-key`; combining it with any of them is a usage error, because a union would let a stray key file widen trust that the root scopes by time. Each entry is used only inside its `validFor` window: a Rekor key (selected by `logId`, which must equal the SHA-256 of the key's DER SubjectPublicKeyInfo or the file is refused) only for an entry whose `integratedTime` lies in it; a Fulcio certificate authority only when the verified `integratedTime` lies in it; a CT log key only when the leaf's `notBefore` lies in it. If the root lists any CT log, an embedded SCT from a log valid at that time is required (as Sigstore clients do); `--require-sct` also fails closed for a root with none. `timestampAuthorities` are checked for shape and not used. A trust policy may store `trusted_root` (absolute path) instead of the three key fields.

`tine trust root update` refreshes that file with a minimal TUF 1.0 client and is the only command that fetches trust material; verification never touches the network. No production TUF root ships with opentine: the first run requires `--root FILE`, an initial `root.json` the user obtained out of band, which must carry a threshold of its own signatures. The client walks `N+1.root.json` (each new root needs a threshold from both the old and the new root keys, and exactly the next version), refuses an expired final root, then checks `timestamp.json` → snapshot → targets for threshold signatures, exact versions, lengths and hashes listed by the parent, and expiry. Rollback is refused for timestamp, snapshot and every snapshot-listed version, against metadata persisted (0600) under `$XDG_CONFIG_HOME/opentine/sigstore/tuf/` after each fully successful update; a root that rotates the timestamp or snapshot keys resets that state (fast-forward recovery). Keys are `ed25519` or `ecdsa`/`ecdsa-sha2-nistp256` with scheme `ecdsa-sha2-nistp256`, over the securesystemslib canonical JSON of `signed`; a threshold counts distinct keys by id and by key value. Only the top-level `trusted_root.json` target is fetched (delegations are not followed); its length and hash are mandatory, and it must parse as a trusted root before it replaces the installed copy. HTTP is one `urllib` GET per file: HTTPS only, no redirects, no proxy environment, a 30 s timeout and per-role size limits. Once an update has succeeded, the installed root is the default for keyless verification that names no key file; without an update, behaviour is unchanged.

**Trust policies (0.16).** `tine trust policy set NAME ...` stores a named set of verify trust roots (`pubkey`, `pin`, `rekor_key`, `require_receipt`, `cert_identity`, `cert_oidc_issuer`, `fulcio_root`) and `tine verify --policy NAME` (or `trust.default`) applies them. Policies are **user-scoped only**: they live in `$XDG_CONFIG_HOME/opentine/trust-policies.json`, written atomically at 0600, and the file is refused (verify exits 1, never falls back) when it is a symlink, not a regular file, group- or world-writable, or owned by another user (the last two on POSIX). A trust root decides which signatures count as authentic, so letting the thing being verified choose it would be circular: a repository's `.tine/porcelain.json` travels with a clone and can never define or select a policy. `tine repo config trust.*`/`policy.*` is refused, and such keys in a cloned or hand-edited file are ignored even after `tine repo config --trust`. Paths are stored absolute and rechecked on every use. `--trust-embedded-key` (TOFU) is deliberately not a policy field, so trusting a key the artifact supplies stays an explicit per-call decision. Flags typed on the command line override policy fields; any key flag replaces the policy's key as a unit, so the policy and the command line never combine two keys.

The easy path is to store the trust roots once and name them on every verify:

```bash
tine trust policy set prod --pubkey ~/keys/release.pub --rekor-key ~/keys/rekor.pem --require-receipt
tine verify run.tine --policy prod                                   # signature under prod's key
tine verify RUN --attestation run.intoto.jsonl --policy prod         # attestation + Rekor receipt
tine trust policy default prod                                       # a bare `tine verify` now uses prod
tine verify run.tine --no-policy                                     # except when told not to
```

Older spellings of these commands still work; [CLI.md](CLI.md) lists them.

## Signing time, signed reports and custody (0.39)

**X20.** An RFC 3161 token bound to a run's digest proves only that the
*content* existed at genTime; anyone can re-sign that content later. A token
bound to `sig:sha256:<hex>` (the hash of one signature block) proves the
*signature* existed at genTime, which is the **verified signing time** the
report records as `signing_time`. A token for a signature the run no longer
carries fails (`timestamp.signature-mismatch`). A run may store several
signature blocks: `signing_time` is reported only from a token over the block
the verdict rests on, and a token over another block dates that block alone.
0.41 checks the signing key's lifecycle window against this time (below).

**X22.** A verify report used to be a claim anyone could edit. With
`--sign-key` it is canonical JSON signed (`tine-sig/3`, domain
`opentine.verify-report.v2:`) by the verifier's key, optionally timestamped
over that signature, and `tine trust verify-report check` detects any edit offline.
It proves *who verified* and *what they concluded*, not that the conclusion
is right: re-run `tine verify` to check the run itself. Without `--pubkey`
the embedded key is trust on first use. Unsigned and `/1` reports are never
treated as evidence.

**Custody.** Custody records reuse the op log's `opentine-log/1`: the signed
checkpoint and Merkle tiles detect edited, dropped or reordered entries, the
`prev` chain detects splices, and each record is signed by its actor's key
(not the log key), so the log key holder cannot forge an actor's record
without that actor's key. Not covered: a log holder who rewrites the whole
log and re-signs the checkpoint is detected only by a pinned `--vkey` or an
earlier checkpoint copy (witnessing arrives in 0.44); `--actor` is the name
the key holder chose, bound to nothing but the key.

**replay/v1.** The attestation signs the replay verdict for one source digest;
it is evidence of what the verifier observed, and carries no transcript text.

## Key lifecycle and verifier hardening (0.41)

**X23, key lifecycle.** Every Ed25519 key (local signing keys, agent keys, the
proxy witness key) is named by its fingerprint and can carry `not_before`,
`not_after` and `revoked_at`. Windows come from the user-scoped
`$XDG_CONFIG_HOME/opentine/key-lifecycle.json` (written by `tine key rotate`
and `tine key revoke`, refused when it is a symlink), a *trusted*
`.tine/agents.toml`, and a trust policy's `key_lifecycle` table; the strictest
window wins, so a cloned project can shorten a window but never lengthen one
the user recorded. The window is judged against the **verified signing time**
(0.39, X20): a signature whose token is dated at or after `revoked_at`, after
`not_after` or before `not_before` fails. Without a verified time the verdict
is the explicit *unverified time* state, and it fails closed for a revoked key:
the signer's own `signed_at` can show a signature is too late, never that it is
early enough. One rule applies the window to the key that verified in `tine
verify` as text and `--json`, with and without `--offline`, `--attestation` (a
verified Rekor receipt gives its signing time), `tine repo verify`, `tine trust
verify-tag`, `tine repo migrate`, `tine trust verify-report check`, `tine fleet record FILE`, a bundle's redacted-copy record, proxy
witnesses (T2) and action manifests. If a lifecycle source cannot be read, no
Ed25519 key passes. Rotation has the old key sign `opentine.key-rotation.v1:` + JCS
of `{schema, old, new, new_public_key, at}`, so the chain from a pinned key to
its successor can be checked; a revoked key cannot endorse a successor. A list of
trusted keys (`eval_signers`, `approvers`, a role pinned by the trust bundle that grants
something) never outlives a local revocation: `tine promote`, `tine lineage check`,
merge gates, oversight approvals and the pinned monitor, auditor, curator, policy and
similar roles drop a revoked key on that machine.

A `revoked_at` in the trust bundle's `key_lifecycle` reaches every machine that reads the
bundle, but not every check looks at it. These do: signature checks under that policy
(`tine verify --policy`, the TypeScript verifier and the browser viewer), merge gates (VSAs,
eval verdicts, approvals) and the evals and approvals of `tine promote RUN --baseline LABEL
--evals DIR`. There a signature only admits something at the moment it is asked for, so a new one
by another key gets past the refusal. A failed verdict or a `reject` by the revoked key still
blocks. No other check looks at it yet: drift tracks, `tine promote --canary`, the `[require]`
evals of `promotion.toml`, custody, budgets, thresholds, safety
cases, incidents, tripwires, monitors, audits, sampling policies, loop stops, oversight, the
hub, lineage, datasets, the signed promotion policy and the rest still accept the key for
every role the bundle names it for.

So take a key's power away by leaving it out of its roles in the next bundle, and out of
every `eval_signers` list, not by the revocation alone; `tine trust bundle create` warns when a bundle revokes a key and still
names it. Know what that costs: the key's records no longer count for anything, so what it
signed to block (a hub delisting, a loop stop, a crossed threshold, a transcript flag) lifts
too, and an older record may become the newest one. Drift tracks that it scored can no longer
be compared, so a promotion that requires tracks is refused and a safety case that cites them
turns invalid; start a new lineage and baseline under another key. First sign again, with another key,
what has to stay blocked. A local `tine key revoke` lifts such blocks in the same way on its
machine, in the checks that drop the key.

Not covered: records in a
custody log (`tine custody verify`), whose old entries outlive the keys that signed
them; revocation is local state, not distributed (there is no CRL or
transparency log of revocations), and a token's `accuracy` does not yet widen
the signing time used for the window.

**X26, RFC 3161.** Tokens must carry exactly one ESS `signingCertificate` or
`signingCertificateV2` attribute (RFC 3161 §2.4.1, RFC 5816) whose first
`certHash` (and `issuerSerial`, when present) is the certificate that verified
the signature; the timeStamping EKU must be critical and the only purpose
(§2.3); a critical TSTInfo extension, or an unrecognised critical extension in
any certificate on the path, is refused; genTime plus or minus `accuracy` must
lie inside the TSA certificate's validity; an issuer with a KeyUsage extension
must allow `keyCertSign`; `--tsa-policy OID` restricts the accepted policies;
the nonce is reported (offline there is no request to match it against, so
`verify_token(nonce=...)` checks it only for a caller that kept one).

**X27, attestation binding.** A `tine-attest/2` record inside an in-toto
statement now names `signer_key` (the signer's fingerprint), and verification
requires the record to be signed by the DSSE envelope's key and, when named,
the named key to be that key. Records written before 0.41 have no
`signer_key`: they still verify when their signature is the envelope key's,
and the attestation check reports them as `record unbound`.

**X31, stale TUF roots.** Before the TUF-installed `trusted_root.json` is used,
the stored `root`, `timestamp`, `snapshot` and `targets` metadata are checked
for expiry (TUF 1.0 §5); an expired or unreadable one refuses keyless
verification (exit 6) with a pointer to `tine trust root update`.
`--allow-stale-root` overrides it with a warning.

## Post-quantum signatures and the hash tag (0.41, X29)

**Signatures.** `tine-sig/3` blocks may use `ml-dsa-65` (FIPS 204) or the
composite `ed25519+ml-dsa-65` (SPEC 4.6.1). The composite is the recommended
form: it stays sound while *either* Ed25519 or ML-DSA-65 is unbroken, because
it verifies only when both halves do, and neither half can be stripped and
relabelled (the algorithm is in the signed header; the ML-DSA half is also
signed under its own context string). What it protects against: a future
quantum adversary forging the Ed25519 half of a signature over content that
was recorded today. What it does not change: the trust model is still a key
the operator chooses (`--pubkey`, or `verified-tofu` for the embedded key);
there is still no PKI; key windows and local revocation are X23 above.

**Compatibility is the downgrade surface.** A hybrid writer puts a classical
Ed25519 block first so a 0.34 verifier still accepts the run (it skips the
post-quantum block). Such a verifier, and any current verifier not asked for
post-quantum assurance, accepts the classical block alone; an attacker who
can break Ed25519 can therefore forge a run that *those* verifiers accept,
whatever post-quantum blocks the honest run carried. A verifier that needs
post-quantum assurance must demand it: `verify_artifact_v4(...,
require_pq=True)` counts only post-quantum blocks, and a document without one
is `unsigned`.

**Implementations.** Signing uses `cryptography` (OpenSSL 3.5+); its signer is
hedged (randomized), so a PQ signature is not reproducible byte for byte. The
stdlib verifier `opentine/_pyz/_mldsa.py` (shipped in `tine-verify.pyz`) is
verify-only, handles public data only, and makes no constant-time claim; it is
checked against NIST ACVP ML-DSA-65 sigVer vectors (valid and modified
signature, hint, commitment and message cases) and against `cryptography`.

**Hash agility is deliberately absent.** An oid's middle field is a reserved
hash-algorithm tag (SPEC 1.3.1); only `sha256` exists. A reader refuses an oid
whose tag it does not implement, naming the algorithm, instead of hashing with
sha256 or ignoring the tag: silently re-interpreting the tag would let two
different digests name "the same" object. Moving to another hash is a format
migration, never a per-object negotiation.

## Fork identity (v2)

A run id read from an artifact is **untrusted input**, exactly like every other
field in a `.tine` file: the loader accepts any string as `run_id`, and an
attacker who supplies an artifact controls both the source id and every step id.
OpenTine never lets that string reach the filesystem verbatim. Every path it
derives from a run id is named by a digest — `runs_dir / f"{id}.tine"` — and a v2
fork id is a SHA-256 of the fork basis, so it is always 64 hex characters no
matter what the source artifact claims. A hostile run id such as `../owned`
therefore enters the id only as a hash input and yields a 64-hex fork id that
cannot steer a write outside the runs directory.

A v2 fork id identifies the *fork act*. It is derived from the source lineage,
the retained slice, the branch, the caller's declared intent, and a recorded
random nonce, and the basis is stored in `metadata.fork` so the fork can prove
its own id. `verify_fork_id(run)` re-derives the id from that record and returns
one of three verdicts:

- **`True`** — the id is exactly what the recorded lineage re-derives.
- **`False`** — a record is present but does not produce the id, so the record
  was edited after the fork.
- **`None`** — no verdict. There is no record to check (a pre-0.4.0 fork, a fork
  made with an explicit `new_run_id`, or a fork created inside a v3 repository,
  whose run object carries no record), or the record is versioned beyond this
  build.

`None` is an abstention and **must never be read as "valid"**. It is the verdict
for legacy artifacts and repository-created forks precisely so the check never
accuses old provenance of tampering, which also means it can never vouch for it. The check is
total on hostile input: a crafted `metadata.fork` (non-dict, bad `slice_size`,
over-deep nesting) yields `False` or `None`, never an exception, and editing the
record cannot forge a `True` verdict without a SHA-256 preimage.

`verify_fork_id` does **not** replace `Run.verify_integrity`. It re-derives the
id from the recorded basis alone and never reads the graph, so editing, renaming,
or removing retained steps — including the fork point — leaves its verdict
unchanged; only `verify_integrity` catches those edits. `verify_integrity`
covers the whole artifact body; treat the fork check as a provenance signal
layered on top of it, not a substitute. It is a provenance check, not an
authorization check — it never gates a write, and an artifact author can always
make their own artifact self-consistent.

## V3 repository and remote

The v3 kernel recomputes typed object IDs, rejects non-canonical envelopes,
validates typed links, and detects missing links/self-links. Deep `fsck` also
checks refs and event cycles. Shallow history is explicit rather than treated as
verified local content.

**Discovery.** `Repo.open` (and every `tine` verb's default `--repo .`) walks up
from the start directory to the nearest `.tine`. On POSIX, a repository found in
a *parent* directory that another user owns is refused (git's CVE-2022-24765
class): adopting a `.tine` planted in `/tmp` or a shared project root would sign
the planter's runs with your key and copy your runs into their store. A
directory you name, or the current one, is trusted as before; list others in
`OPENTINE_SAFE_DIRECTORIES` (`os.pathsep`-separated, `*` for all). Windows has
no owner to compare and is not checked. A bare repository (`tine init --bare
DIR`) opens at its own path.

**Run annotations.** A run's tags and metadata live in an annotation object
named by its `annotations/<digest>` ref. Unreferenced annotations are still read
— every clone has relied on it, since `fetch` names only the branch tip's — but
not one that a pack delivered for a run the repository *already held*: those are
recorded in `.tine/unadopted` at install time and skipped, because anyone
handing over a pack (or writing to a shared remote) could otherwise attach
"approved" tags to an untagged local run. An annotation a pack carries is
recorded as unadopted unless its run arrives in the same pack and was not
already held — including one aimed at a run the pack does not carry, so an
annotation planted ahead of its run is not adopted when the run arrives later.
`fetch` adopts the advertised annotation refs of the runs it delivers, and
never one whose chain holds an annotation recorded as foreign at install — so
a remote cannot plant a note through its ref for a run it only names as a
shallow boundary. For a run
that was already held, the remote's head is kept as
`remotes/<name>/annotations/<digest>` and adopted only on request
(`tine share fetch --adopt-annotations`), so a co-writer on a shared remote cannot
relabel a run you already hold by pushing an annotation ref. The unadopted record is bounded: a foreign annotation that no longer fits is
not installed (with a warning), and a damaged or over-limit record makes the
fallback adopt nothing rather than fail. Unheaded lookups read only the run's
own annotations through a non-authoritative target cache in `.tine/indexes/`.

The reference remote requires TLS, with one exception that takes no opt-in: when
the base URL's host parses as a **literal loopback IP address** — anything in
`127.0.0.0/8`, `::1`, or an IPv4-mapped loopback address — a plain `http://` base
URL is accepted, and the client attaches its `Authorization: Bearer` header to
that plaintext connection. Any other host must use HTTPS or an explicit
insecure-development opt-in (`--allow-insecure` on the client, `--insecure-dev`
on the bundled server). The check is a literal IP parse, so the hostname
`localhost` is **not** recognized as loopback and an `http://localhost:...` base
URL is refused rather than allowed.

Authenticated repository clients disable implicit environment proxies,
preventing loopback bearer credentials from being forwarded through ambient
proxy variables. Remote URLs must be `https://` (or `http://` to a literal
loopback IP, or with `--allow-insecure`); no other scheme is accepted. `--token`
puts the bearer token in argv and warns; prefer `TINE_REMOTE_TOKEN` or
`--token-file PATH`. Bearer tokens are stored as hashes in memory and
compared in constant time. OIDC ships a `JWTVerifier` (RS256/ES256) that validates the JWS
signature against a JWKS plus issuer, audience, authorized party, expiry, and
not-before claims; unsupported critical headers, weak RSA keys, and token types
other than `JWT` / `at+jwt` (a DPoP proof, logout or security-event token from
the same issuer) are rejected. Discovery is dependency-injected and HTTPS-only.
A discovered JWKS is refetched when a token names an unknown `kid` — at most once
per `refresh_interval` (60 s) — and once it is older than `max_key_age` (1 h); a
failed refetch keeps the current keys until that age, after which every token is
refused, so a key the issuer rotates out stops verifying within the hour. A
static JWKS is the operator's pin and does not expire. Token checks wait for a refetch in
progress, so the `fetch` given to discovery must carry its own timeout. A custom verifier can still be
injected, in which case the integrator is responsible for equivalent signature
and claim validation. Authorization combines a tenant namespace with
reader/writer/admin roles. Moving `promotions/*`, and moving or replacing an
existing `tags/*` ref, also needs `promote` / `retag`, which only `admin` holds
unless the operator sets `writer_promotes` (`tine repo serve --writer-promotes`);
creating a tag is a writer's. An OIDC tenant claim must be a valid tenant name.
`azp` must be absent (single audience), the audience, or one of the verifier's
`authorized_parties`.

Installed objects are AES-GCM encrypted at rest with a per-tenant key derived
from the configured local master key; the associated data (`TINEAES3`) binds
the purpose, the tenant and the slot — the object id, or the upload id and
offset — so a ciphertext opens only where it was written. A resumable upload
is stored as independently authenticated, upload-bound encrypted frames until
verification and installation, and belongs to the identity that declared it:
any other identity's append, progress check or completion is refused and
audited; its directories/files are also
restricted to mode 0700/0600 on POSIX, and stale uploads are reaped. `TINEAES1` and
`TINEAES2` ciphertext (tenant-bound only) remains readable unless
`TINE_REMOTE_REFUSE_LEGACY_SEALS=1` is set; `tine serve reseal --to aes4
--from aes2`
rewrites it first. Since 0.35 `KMSKeyProvider` writes slot-bound `TINEAES5`
envelopes (a KMS-wrapped data key); a custom adapter opts in to slot binding by
implementing `seal`/`unseal`. Since 0.41 (roadmap X28, on disk `TINEAES6`
because `TINEAES5` was taken by the 0.35 envelope) setting `TINE_KMS_KEY_ID`
(with a 32-byte `TINE_KMS_KEY`, optional `TINE_KMS_KEY_EPOCH`) selects
`XAESKeyProvider`: the key id and epoch are in the header and the associated
data, sealing is XAES-256-GCM with a 192-bit random nonce (no practical nonce
reuse bound per key), retired `(key_id, epoch)` masters stay readable through
`previous`, and `TINE_REMOTE_SEAL_PAD=1` pads to the Padmé size so ciphertext
length leaks only O(log log L) bits. Older forms keep opening; `tine serve
reseal --to aes6` rewrites them. The reference server requires a key
provider; production deployments should supply a KMS-backed provider and handle
rotation outside this minimal server. SQLite audit rows form a serialized
HMAC-SHA256 chain. An authenticated head stored outside SQLite detects end
truncation as well as interior modification, deletion, and reordering. The
reference app derives the audit key from its local KMS master. A custom
`KMSKeyProvider` must supply a stable external audit-key derivation callback (or
the app must receive `audit_key`) and construction fails closed otherwise; it
never silently writes a production audit key beside SQLite. Direct
`SQLiteBackend` development use creates a mode-0600 sidecar key and tightens
looser existing permissions. Unchained legacy rows are refused unless
`--migrate-legacy-audit` explicitly trusts the database. The resulting chain is
reported as `legacy-unverified`, not cryptographically verified. Audit rows
commit before the external anchor advances; an anchor exactly one committed row
behind is forward-healed after interruption only when that row's HMAC verifies.
An OS-level lock spans database commit plus checkpoint update across processes.
Verification normally compares stable before/after database and authenticated-head
snapshots, taking the same exclusive lock only when a concurrent append requires a
consistent retry. Any other missing or mismatched anchor
requires `--reanchor-audit-head` with the already verified database head; the
migration flag cannot re-anchor a keyed chain. Chain verification is read-only.
Database triggers remain defense in depth. Local refs use exclusive lockfiles;
remote refs use SQLite `BEGIN IMMEDIATE` CAS. Run-moving refs are restricted to
run objects. Each audit append authenticates the current tail row and external
head in O(1); startup and explicit administrator verification stream and
authenticate the complete chain. Historical interior tampering therefore cannot
be laundered into a valid chain and is detected at startup or explicit verify,
though an append alone is not a full historical scan. Admission policies can
reject oversized or costly writes.

Refusals are audited as well as successes: a denial under the identity's
tenant (or the one it asked for when its own is not a valid name), an
authenticated failure (invalid pack or ref, admission refusal) like any
request, and unauthenticated `401`s counted and written at most once a
minute per tenant named in the URL — under the reserved `_server` tenant when
it names none — so anonymous traffic cannot grow the log faster than that. No
token, header or body is recorded. `GET /audit/verify` reports only the
chain's status: the head is server-wide and would show a tenant admin every
other tenant's activity. The reference store walks the whole chain at most
every five minutes and on every call authenticates the rows appended since
the last verified point, up to the authenticated anchor; interior tampering
is therefore caught at the next full walk, not at the next call.

Control-plane ref discovery is capped at 4,096 refs and 896 KiB of names and
ids, so a full listing stays under the 1 MiB control response every client
accepts; `update_ref` enforces both before committing. An annotation ref is bound
to its run by the target the index recorded when the annotation was installed
and verified, so listing decodes nothing in the normal case; an annotation the
index has no record of (a custom index, an interrupted install) is still decoded
under a 1 MiB-each, 8 MiB-aggregate budget, with a pre-read size check when the
object-store adapter supports it. `update_ref` runs the same listing check with
the new ref included before committing, so no write can leave a tenant's
listing — and with it every fetch, clone and push — permanently refused.
Reference filesystem reads reject linked, non-regular, or oversized encrypted
object leaves before decryption.

An object can carry at most 1,000 associated annotations and attestations,
enforced at install before anything is written; installs that carry
associations are serialized from that check to their last write, so concurrent
packs cannot overshoot it (per server process). Associations also cannot make a
fetch fail: a pack walks the object graph first and adds each run's
associations only while they fit the 10,000-object budget, keeping a run's
annotations ahead of its attestations, and reports the runs left short
(`Opentine-Associations-Omitted`, `associations_omitted`). A request body is
read before a worker takes one of the server-wide install slots, so a slow
upload cannot hold them.

Operator maintenance is offline: `tine repo serve --root DIR ACTION` opens the
server's storage directly to list refs, delete a ref (CAS), list or delete
objects that no ref reaches except as associations, or purge objects no ref
reaches. There is no HTTP endpoint for any of it, so no token — admin role
included — can delete over the network. Purge keeps everything a ref reaches
with the associations a fetch would carry, everything written within the grace
window (default one hour, so a push between its pack install and its ref update
keeps its objects), and anything it cannot decode; it deletes in batches inside
SQLite write transactions that re-read the refs and the objects installed since
its scan. `delete-objects` refuses an object a ref names or a reachable object
links to. Every action, dry runs included, is written to the tenant's audit
chain — a destructive one as `started` before and `ok` (with a digest of the
removed ids) after. The exception is `check-vsas`, which only reads the log. A pack install fences itself against a running purge:
after writing, it re-checks every object it wrote or links to inside the same
SQLite write lock purge takes per batch, restoring what a batch removed and
restarting each object's age, which purge re-reads under that lock before
deleting — so a re-pushed orphan, or a new run sharing an old blob, is never
left on a ref with objects missing. Purge with `--grace-seconds 0` gives up the
in-flight-push protection between an install and its ref update; such a push
can at worst fail its ref update and need a retry.

The bundled HTTP server bounds what a client can hold: a connection must
complete its TLS handshake, request line and headers within
`--header-timeout` (10 s, a total, not a per-read timeout); one peer address
holds at most `--max-connections-per-peer` worker slots (half by default; IPv6
clients are grouped by /64, IPv4-mapped addresses by their IPv4 address); a
connection that finds every slot busy is answered `503` (closed, over TLS)
without blocking the accept loop; and negotiation, fetch and install each
wait at most 30 s for one of their bounded slots before `503`. Request logs
omit query strings and upload ids. `--insecure-dev` binds loopback only
unless `--insecure-dev-any-host` is given. Purge streams the tenant's objects
(no 100,000-object bound), and installs that add associations serialize
across processes through a file lock beside the SQLite database. Search
returns at most 1,000 objects, newest first, with `truncated`. A pack's
associations (annotations and attestations) are budgeted by object count,
encoded pack-body bytes, source bytes and the shallow-boundary list a
depth-limited pack carries; an association set that does not fit
is left out and its run reported as `associations_omitted`, so no association a
writer attaches can make another run unfetchable. Remote URLs may not carry
credentials, a query or a fragment — checked on the URL as given, before an
embedded tenant is split off, and the tenant must match the server's tenant
grammar — remote errors name only the HTTP status and
path, and `--token-file` warns when the file is readable by group or others.
`tine repo serve purge --grace-seconds` below 60 needs `--force` (or `--dry-run`).

The local authenticated-head file detects database-only rollback, but a host
administrator who restores both SQLite and that file to an earlier valid pair
can also restore a valid historical chain state. Deployments that must detect
coordinated full-host rollback need a monotonic off-host checkpoint or a custom
externally anchored audit sink.

Client-side redaction enables authorized server-side indexing but is not
end-to-end encryption: an authorized server decrypts objects. Operators remain
responsible for TLS certificates, KMS/identity configuration, database backups,
retention policy, rate limiting, and host hardening.

The filesystem object write, metadata update, and audit append are not one
distributed transaction. An audit-sink failure is surfaced to the caller, but a
mutation may already have completed without an audit row; chain verification
authenticates the rows that exist, not the completeness of the operation log.
Deployments requiring atomic compliance logging should provide a transactional
storage/index/audit adapter or externally anchored audit sink.

The bundled server applies request/upload limits, bounded worker concurrency,
socket inactivity timeouts, and an absolute request deadline, but remains a reference WSGI
deployment rather than a
turnkey high-availability edge service.

## Artifacts you did not write are untrusted input

Everything above describes producing artifacts. Reading one somebody else
produced is a separate trust boundary. A `.tine` file received from elsewhere, a
fetched pack, and a blob holding a recorded model response are all
attacker-influenced input, so the readers are bounded rather than trusting, and
every bound a reader enforces is also enforced at write time — a rule applied on
one side only produces files that save cleanly and then fail every later load.

- **Size.** A `.tine` artifact must be a regular file of at most 256 MiB, read
  through a bounded read rather than a whole-file slurp.
- **Nesting.** One nesting bound, `MAX_JSON_DEPTH` = 512, is shared by the
  canonical encoder and the pre-parse structural scanner, so what a writer emits
  is exactly what a reader accepts. The redaction and canonicalization walks
  carry a separate bound, `MAX_CANONICAL_DEPTH` = 768, which refuses deeply
  nested or self-referential caller data before it can exhaust the stack.
- **Structure.** A pre-parse scan caps structural tokens relative to size before
  the JSON parser allocates anything: for `.tine` artifacts a floor of 200,000
  tokens, an absolute ceiling of 16,000,000, and between them one structural
  token per 4 bytes. Bounding density rather than size alone is what makes
  container amplification unprofitable, because a container costs about 2 bytes
  on disk and far more once materialized. Repository blobs are compact canonical
  JSON, where a structural token is exactly one byte, so they carry the same
  floor and ceiling at one token per byte; the writer applies the reader's budget
  to the same bytes, so a blob wide enough to save stays narrow enough to load.
- **Numbers.** An integer literal is capped at 4,096 digits, non-finite numbers
  (`NaN`, `Infinity`) are rejected, and duplicate object keys are refused rather
  than resolved last-wins — all three are parser differentials between
  implementations.
- **Unicode.** A string holding an unpaired UTF-16 surrogate has no UTF-8
  spelling at all, so no two readers would reconstruct it identically and neither
  the digest nor the canonical form can be computed over it. It is refused, with
  the offending field path named, on both the write and read sides.
- **Shape.** Fields the object validators leave open are read through explicit
  shape guards, so a present-but-wrong-typed field produces a typed refusal or a
  documented fallback rather than an `AttributeError` or `TypeError` raised from
  inside the loader — a crash on an object `fsck` calls healthy takes out every
  command at once. Run and step records are validated against the reader's own
  rules before a save is allowed to persist.
- **Byte budgets.** `diff`, `inspect` and context slicing bound both the size of
  each object they read and their aggregate source and output bytes, and refuse
  instead of reading unboundedly. Refs, shallow-boundary files and repository
  config are read under their own smaller caps.
- **Boundaries.** An object beyond a shallow clone's fetch boundary is a typed
  refusal naming the boundary, not a missing-object error.
- **Terminal output.** Text taken from an artifact, repository, catalog or
  remote reply has control bytes, C1 codes, bidirectional formatting characters
  and invisible/format characters (zero-width, word joiner, BOM, line/paragraph
  separators, Unicode tags) removed and console markup escaped before the CLI
  prints it, so a recorded model response cannot repaint, reorder or hide text
  on your terminal. That includes error lines: an uncaught exception prints one
  sanitized `tine: <message>` line (`OPENTINE_DEBUG=1` restores the traceback),
  and MCP tool output and errors are cleaned the same way. When output goes to a
  terminal, one filter around every verb passes only text, line breaks, tabs and
  colour, whatever the verb itself did; `tine run`, `replay` and `resume` are left
  out of that filter, because a script of yours may draw on the terminal. `tine
  prompt get` into a pipe or a file writes the template exactly as it was signed.
- **Writes under `.tine`.** A `.tine` folder can arrive with a clone or an archive.
  Every state file, cache, index, log and lock below it (or below a bare repository)
  is written only when no part of its path in the folder is a link, a special file
  or a hard-linked file; a cache behind a link is not read either. Files are replaced
  atomically. A path you name outside a repository is written as you name it.
- **Checkpoint archives.** `tine lineage import|snapshot|resume-check` inflates a
  compressed tar only up to its byte limit, and refuses a long-name or PAX header
  over 1 MiB before reading it. The nesting check in front of the JSON decoder keeps
  no state per character of a string. `tine rewind` does not replay an edit that
  grows a file past 64 Mi characters, and rebuilds at most 256 Mi characters at once.
- **Imports.** `tine import` applies the `.tine` reader's structural-token budget
  to every whole document and every JSONL line before `json.loads`, and enforces
  its byte cap by bounded reads for every source — pipes, FIFOs, devices and
  stdin included. A JSON document serialized into an attribute string
  (`gen_ai.*.messages`) is decoded only within the JSONL line bound and the
  structural-token budget. A run imported from an agent CLI's own session log is
  the agent's own account, which it could have edited: it records
  `metadata.capture.agent_writable = true`.
- **Depth on write.** The repository writers (`put_run`, `repo migrate --to-v3`, `fork`)
  keep values nested up to `MAX_JSON_DEPTH` and refuse a deeper or circular value
  with `ValueError`; they never truncate silently. Only the trace and live
  recorders still cut a value at their recording depth.

These are containment bounds, not a guarantee that content which passes them is
safe to act on. Recorded model output remains untrusted text; see the non-goals
below.

`tine replay --harness` without `--prompt` sends the artifact's recorded
`user_prompt` to a live agent CLI — that is what a replay is — and prints the
source, length and a sanitized preview on stderr first. Since 0.35 it does so
only when the artifact is signed by the trusted key (`.tine/agents.toml`) of the
agent its identity claims, or `--trust-recorded-prompt` vouches for it;
otherwise it refuses. Replaying someone else's artifact with a harness that has
tool access is running their task: pass `--prompt` to send your own. A key
pinned in `agents.toml` verifies only runs whose identity claims the agent it is
listed under.

## The standalone verifier (`tine-verify.pyz`, 0.39)

`tine-verify.pyz` is a release asset that verifies a `.tine` file (format v4 or
v2) or an evidence folder with only the Python 3.11+ standard library: run it as
`python3 -I -S tine-verify.pyz PATH [--pubkey KEY.pub | --key-file KEY]`.

- **What it trusts.** Its own bytes, checked against `SHA256SUMS` and the
  release's build-provenance attestation, or rebuilt from the tag (the build
  is reproducible, see `docs/RELEASING.md`). It contains no native code: SHA-256,
  HMAC, zlib and xz come from the stdlib, and Ed25519 verification is a
  pure-Python RFC 8032 routine (`opentine/_pyz/_ed25519.py`, verify only) that is
  tested against the RFC 8032 and Wycheproof vectors and agrees with OpenSSL on
  all 210 Wycheproof cases. No secret ever reaches it, so it does not need to
  be constant-time. ML-DSA-65 (0.41) is likewise a pure-Python FIPS 204
  verifier (`opentine/_pyz/_mldsa.py`), tested against NIST ACVP sigVer vectors.
- **What it checks.** The `digest` and `signature` checks of
  `tine verify --offline`, with the same outcomes and reason codes. They are
  computed with `opentine/kernel.py` vendored verbatim: every v4 envelope oid is
  re-derived, links are validated, the root's closure must reach every object
  and annotations form one chain. A trusted Ed25519 key must equal the embedded
  key and must not be of small order. Evidence folders also get the manifest
  and custody checks. A test holds its verdicts equal to `tine verify --offline`
  on the compat fixtures, the conformance integrity vectors and tampered v4 runs.
- **What it does not check.** The full run-record validators of
  `opentine.repository.runs.load_run`, the `upgraded_from` record's shape,
  attestations, Rekor receipts, certificates, timestamps and action manifests.
  For those, use `tine verify --offline`.
- **Network.** Before it reads anything, the verifier replaces every socket
  connect and name lookup in its process with a refusal. Offline verification
  never touches the network (ROADMAP §2).
- **zstd.** zstd needs a native decoder, so zstd-coded content is refused with
  `digest.zstd-unsupported` and the hint to re-export. `tine export evidence
  --with-verifier` re-encodes zstd runs to the archival codec (xz, else zlib)
  over the same uncompressed bytes, which leaves digests, roots and signatures
  unchanged, and puts the pyz in the folder under the manifest.

## Storage compression and indexes

Compressed artifacts, objects and packs are inflated only after their declared length is checked against the reader's limit and a 1000:1 ratio, and they must inflate to exactly that length with nothing after the frame; nested compression and unknown codecs are refused. Packed objects are checked against their ids on every read and by fsck. A pack index must tile each block exactly, a block of several objects stays within 1 MiB and must inflate to exactly the size its entries describe, and fsck, gc and archive restore read block by block, so a crafted pack cannot force a large block to be re-inflated per object. Each stored body is one object or one run, so compression never mixes a secret with attacker-chosen input in one frame, and identities and signatures never cover stored bytes. The action index (`actions.sqlite`) is a rebuildable cache built only from redacted run content; every query filter is bound as an SQL parameter.

## MCP server

`opentine.mcp_server` is a shipped entry point (the `mcp` extra) that hands a
model tools which read a repository and, only when the operator opts in, mutate
it.

- **Read-only by default (0.35).** The shipped server registers only the
  allowlisted read tools. The write tools (`fork_run`, `fork_run_v3`,
  `resume_run_v3`, `attest_run`, `evaluate_run`, ...) are exposed only with
  `python -m opentine.mcp_server --allow-writes`, with
  `OPENTINE_MCP_ALLOW_WRITES=1` in the server's environment, or when a host calls
  `create_server(..., read_only=False)`; `--read-only` always wins. Since 0.36
  every tool comes from one registry (`opentine/mcp/registry.py`) annotated
  read or write: a tool without an entry is never exposed, and writes mode adds
  exactly the annotated write set. Before 0.35
  the write tools were on unless `--read-only` was passed.
 The run content the model reads
through those tools is untrusted: text recorded inside a run can address the
model directly, so every repository tool assumes its arguments may have been
chosen by whoever produced the run rather than by the operator.

- **One repository.** A run or eval folder a client names must resolve, symlinks
  followed, inside the repository's work tree or its runs directory; anything
  else is refused as `outside-repository`, whether or not it exists. A path that
  is outside as written is refused before the file system is asked about it. The
  same refusal answers `query`, `query_index`, `recall` and `search_runs` when
  their index is a link, and every call to `tine mcp serve` while `.tine_runs`
  links out of the repository; `code_graph` leaves out files reached through a
  link. `query` reads the index an operator built, read-only, and never builds
  one. It ends after 5 seconds, or when its call is cancelled, and no value in it
  may pass 100,000 bytes.
  `tine mcp serve` takes writes from its own `--allow-writes` flag only, not
  from `OPENTINE_MCP_ALLOW_WRITES`.
- **Ref confinement.** MCP fork and resume may write only refs under
  `experiments/`. MCP forks and resumes only *create* refs (an existing
  `experiments/*` ref is never moved), and mainline (`heads/`), release gates
  (`promotions/`), labels (`tags/`) and remote-tracking refs stay operator-only.
  The namespace test runs on the canonical ref name, not on the caller's string,
  so it cannot disagree with the name that later reaches the filesystem, and the
  fully qualified `refs/experiments/...` form is still accepted.
- **Promotion is off by default.** `promote_run` is registered only when a host
  passes `allow_promotion=True` to `register_repository_tools`; the shipped
  server never passes it, even with `--allow-writes`, so the tool is not
  exposed. A promotion ref is a
  release gate — the compare-and-swap prevents an existing promotion being
  clobbered, but creating one is an operator decision, not a model's.
- **Attestation is a claim, not a signature.** Evaluation and attestation tools
  record a caller-supplied `signer` label and no cryptographic signature, with
  the same self-asserted-identity caveat as the signing section above. An
  evaluation score outside ±1e6 is refused by `attest_run` as by
  `evaluate_run`, and search ignores an unsigned score outside that bound
  whatever wrote it; only a well-formed signature block counts as signed.
  `attest_run` refuses approval, promotion and admission claims, and a claim whose
  keys would read as other keys once hidden characters are dropped from them.
- **Bounded writes.** `fork_run` refuses a source over 32 MiB, a runs directory
  already holding 5,000 runs, or one already holding 1 GiB; `fork_run_v3` and
  `resume_run_v3` refuse a prompt or policy over 1 MiB and a model name over 256
  characters; `attest_run`/`evaluate_run` cap a claim at 64 KiB of JSON and a
  signer at 256 characters.
- **No hidden characters.** Every MCP tool and resource result has bidi,
  zero-width and Unicode tag characters removed before it is returned — text a
  client's model reads and a human reviewing the transcript cannot see.
  `list_runs` leaves out a run file whose name carries such characters and
  reports how many it skipped.
- **No host paths.** `list_runs` and `fork_run` report paths relative to the
  runs directory.

A host that enables the write tools should treat the repository itself as the
security boundary. A model holding the fork tool can create runs and consume
storage under `experiments/`, and the tools run with whatever filesystem access
the host process has.

## `tine export html` HTML

`tine export html` writes one static page per run. Every recorded string is scrubbed
by the redaction pass again when the page is rendered (an artifact written by
an older or foreign tool may never have been redacted) and is HTML-escaped. The
page carries a Content-Security-Policy meta tag (`default-src 'none'`, the one
inline stylesheet allowed by its SHA-256 hash, `script-src 'none'`), so no
script, frame, image or outbound request runs even if markup slipped through.

## Git links, porcelain hooks and sandboxes (0.12)

The git-link commands (`tine repo integrate git`, `tine agent blame --git`) run git with the same hardened configuration and scrubbed environment as the shell tool. The installed hook runs `python -I -m opentine.cli git trailers` (isolated, so a repository's own files are never imported) and swallows every failure, so it can never block a commit; it only reads the action index (redacted data) and appends trailers. Anything read back from git is used only if it matches the run-id grammar.

Repository aliases, client hooks and remote token files take effect only after `tine repo config --trust` on this machine, which records the exact bytes of `.tine/porcelain.json` under `$XDG_CONFIG_HOME/opentine/trusted-repos.json`; any other edit makes them inert, so a cloned repository never runs anything. Hooks run with a scrubbed environment and a timeout.

## Assurance tiers (0.39, X21)

A transcript or trace the agent wrote is evidence the agent could have edited;
captures that the agent itself can write cannot be told apart from honest
ones. Every run therefore carries an assurance tier, and the *verified* tier is
computed by `tine verify`, never read from the run:

| Tier | Meaning | What verify checks |
| --- | --- | --- |
| T0 | Self-reported import (Claude Code, Codex, Gemini, ATIF, OTel, ...) | nothing beyond integrity |
| T1 | Captured turn by turn by `tine hook capture` | the recorded claim (no signature) |
| T2 | Witnessed by `tine record` or `tine mcp-proxy` | a `tine-sig/3` Ed25519 signature that a trusted **proxy key** verifies |
| T3 | T2 plus an RFC 3161 timestamp | additionally, a timestamp token over the run digest that a `--tsa-roots` root verifies |

- The proxy key is made by `tine trust proxy keygen` and lives in
  `$XDG_CONFIG_HOME/opentine/proxy-keys/` (private half 0600), a sibling of the
  agent-key directory. A key whose fingerprint is also one of this user's agent
  keys is never accepted as a witness, so an agent signing its own run with its
  own key cannot reach T2.
- A run whose claim says T2 but whose signature is missing, forged, made by
  another key, or whose digest fails, is reported T0. The claim is reported
  beside the verified tier so the gap is visible.
- `--min-assurance TIER` turns the tier into a gate (exit 4).
- Limit: in 0.39 the proxy key is a file readable by the user the proxy runs
  as. An agent running as that same user with file access can read it; T2 is
  meaningful when the proxy runs under a separate account or on another host.
  Since 0.41 the key is encrypted at rest, and `tine trust proxy migrate --to URI`
  moves it into ssh-agent, a PKCS#11 HSM or a cloud KMS (below).
- `tine verify --compare-capture` lines up the witnessed actions with the
  transcript's and reports each missing, unwitnessed or changed step.

## Key storage and signers (0.41, X24)

Until 0.40 every private key was a plaintext-hex seed in a 0600 file. Since
0.41:

- **Encrypted at rest.** `tine keygen`, `tine keygen --agent` and `tine trust proxy
  keygen` write encrypted PKCS#8 (PBES2, AES-256-CBC, PBKDF2-HMAC-SHA256 via
  `cryptography`'s `BestAvailableEncryption`). The passphrase comes from
  `OPENTINE_KEY_PASSPHRASE`, the OS keyring (opt-in, `OPENTINE_KEY_KEYRING=1`),
  or an interactive prompt; it is never written beside the key. A wrong
  passphrase fails closed. The environment variable is visible to other
  processes of the same user and to anything the process spawns: it protects a
  copied or backed-up key file, not a key on a host an attacker already runs
  code on as that user.
- **Legacy keys.** A plaintext-hex key still loads, with a
  `PlaintextKeyWarning`; `tine key encrypt PATH` converts it. `--unencrypted`
  still writes one, deprecated. The op-log/custody log key
  (`.tine/log/*/key`) stays plaintext so the log can append unattended.
- **One `Signer` interface.** Every Ed25519 signature (`tine-sig/3` run blocks,
  attestations, custody records, verify reports, push manifests, evidence
  custody, in-toto envelopes, the proxy key) goes through `sign(message)`,
  `public_key`, `algorithm`, `key_id`. Backends: a key file; **ssh-agent** (the
  agent protocol over `SSH_AUTH_SOCK`, no SSH library); **PKCS#11**
  (`CKM_EDDSA`); **AWS KMS** and **GCP Cloud KMS** (pure Ed25519, never
  Ed25519ph). The key never leaves the agent, HSM or KMS. A returned signature
  is verified against the backend's public key before use, so a misconfigured
  backend signing with another key fails instead of producing a block nobody
  can verify. The signatures are ordinary Ed25519, so every existing verifier,
  the standalone `tine-verify.pyz` and the TypeScript verifier included,
  checks them unchanged.
- **Proxy key in hardware.** With the T2 proxy key in an HSM, KMS or an agent
  on another host, an agent running as the proxy's user can no longer copy the
  key, only ask the signer to sign while it has access (an ssh-agent socket or
  KMS credentials are still that user's to use). `proxy.signer` stores the URI,
  never a `pin-value`.
- Not covered: key validity windows (`not_after`, `revoked_at`) are the 0.41
  verifier-hardening work; AWS KMS signs at most 4096 bytes of raw message,
  so a large run cannot be signed there directly.

## Known Non-Goals

- OpenTine does not sandbox arbitrary third-party CLI agents by itself.
- OpenTine does not guarantee that model output is safe to execute.
- OpenTine does not provide key distribution, identity binding, revocation, or multi-signature (`tine-sig/2` is single-signature).
- OpenTine does not currently provide encrypted `.tine` artifacts.
- The reference remote is not a hosted control plane, payment system, or a
  turnkey high-availability deployment.

## FIPS mode (0.41, X30)

`tine --fips` (or `OPENTINE_FIPS=1`) first requires that `cryptography` runs on
an OpenSSL 3 with the FIPS provider active (`is_fips_enabled()`), and fails with
exit 6 (`trust_required`) otherwise. It then refuses non-approved primitives
before use: ChaCha20-Poly1305, and xz's CRC64 where it is the only integrity
check (writing the archival xz form, whose stdlib reader relies on it). It
accepts AES-GCM, XAES-256-GCM (AES only), HMAC-SHA256, SHA-256 and Ed25519
(FIPS 186-5). zstd, zlib and xz used as compression under a SHA-256 content
address are not cryptography and stay allowed. Verify reports record
`crypto: {mode, provider_fips, openssl}`. opentine does not itself carry a
FIPS validation: the boundary is the OpenSSL FIPS provider, and the CI job
`fips` (Red Hat UBI 9, cryptography built against the system OpenSSL with the
provider forced on through `OPENSSL_CONF`) is the gate; on other platforms its
real-provider test skips. Ed25519 is approved, but an OpenSSL 3.0 FIPS provider
may not ship it, in which case Ed25519 operations fail inside OpenSSL.

## Known limits

- `coord._loop_hold.held_stop` picks among several held loop stops by the
  lowest object id. A planted stop with a smaller id can take over which stop
  is reported (its signer and verification). Every held stop still blocks, so
  this cannot lift a stop; it only affects attribution. Audit-game `latest()`
  orders signed records by their self-claimed `at`, and seal and reveal
  signers are not role-checked. Records now count as signed only when their
  `signer` is the signing key, so a later findings record from a non-auditor
  key wins `latest()` but is reported as `advisory:audit-game.auditor-unpinned`
  rather than as the auditor's verdict.
