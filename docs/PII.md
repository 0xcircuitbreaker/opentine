# PII detection and hybrid search (0.46)

OpenTine removes credentials from everything it stores (`opentine-redaction/2`,
[SECURITY_MODEL.md](SECURITY_MODEL.md)). 0.46 adds `opentine-redaction/3`:
that ruleset plus personal data, used where you ask for it:

* `tine redact check --pii` writes **version 2 redaction reports** (SPEC
  4.13.1): each finding names the object and the detectors that fired, never
  the matched text, and the report records the classifier by name.
* `tine repo search --hybrid` embeds only text that has been through both
  rulesets, so a vector cannot carry a secret or a person's details.

Write-side redaction is unchanged: stored objects are scrubbed of credentials
only. Nothing in this document sends text off the machine.

## Credentials inside longer text (0.88.1)

The field walk that scrubs event attributes, usage, billing and fork overrides
reads a string as one `name=value` pair. Before 0.88.1 it kept, in clear, a
credential anywhere else in the text (pre-existing on every release before):

| Shape | Kept | Removed |
|---|---|---|
| later line of a `.env` / shell file (`DB_HOST=x\nPASSWORD=...`) | the name | the value |
| URL query parameter (`?token=`, `&access_token=`, `&sig=`, `&key=`, `api_key=`) | the URL and parameter name | the value |
| URL userinfo (`postgres://`, `mysql://`, `redis://`, `amqp://`, `mongodb+srv://`, `https://`) | scheme, user, host | the password, `/` included |
| PEM private key (PKCS#8, RSA, EC, OpenSSH, encrypted) and PGP private key block | `[REDACTED PRIVATE KEY]` | the whole block |
| an assignment on the line after a base64 line | the base64 line and the name | the value |
| all-capital run-together name (`MYSQLROOTPASSWORDPRODUCTION= x`) | the name | the value |

A string with one of these shapes now goes through the byte scanner
(`opentine/redact/strings_scan.py`), which keeps a signed note's or checkpoint's
base64 lines byte for byte. All-capital names are matched in both halves.
Tests: `tests/test_redaction_gaps.py`.

## Publication redaction (Unreleased)

A redacted public copy (`tine bundle create --redacted-public`, `tine share publish
hf`) is the version of a run meant for other people, so it also loses what
names the machine and the people on it. After the credential ruleset, every
blob and payload of the copy goes through `opentine-redaction/2+publish/1`
(`opentine/redact/publish.py`), the name its `opentine.redacted-copy` record
carries:

| Kind | What | Becomes |
|---|---|---|
| `path` | `/root`, `/home/<u>`, `/var/home/<u>`, `/Users/<u>`, `/mnt/<d>/Users/<u>`, `X:\Users\<u>`, UNC `\\host\Users\<u>` / `\\host\home$\<u>` (any separator, JSON-escaped at any depth or URL-encoded), `~/` and `~<u>/` where a path starts (line start, space, quote, `=`, `:`, opening bracket); `/c/Users/<u>`, `/cygdrive/<d>/Users/<u>`, `\\wsl.localhost\<distro>\home\<u>`; also behind an escape or terminal code, a diff sign, `a/` or `b/` in a diff header, a flag such as `-I`, a percent escape, `file://<host>`; never a lone `~` or one inside an identifier, regex or string (`foo#!~bar`, `HEAD~3`, `~mask`) | `<HOME>`, rest of the path kept |
| `email` | `local@domain.tld` (also `%40`, `\u0040`, fullwidth `＠`) where the TLD is a known generic TLD or a two-letter country code that is not a common file extension | `<EMAIL>` |
| `user` | the user of `user@host:path`, of any URL's `scheme://user[:pw]@host` and `<login>@host` (a shell prompt), unless a service account (`git`, `hg`, `ubuntu`, `ec2-user`, ...) | `<USER>@host` |
| `user` | an `actor`, `actors` or `writers` value equal to this machine's login, when that login names a person (not `root`, `local`, `nobody`, ...) | `<USER>` |
| `telemetry` | harness/operator records an agent CLI wrote into a captured step output, defined per harness in `HARNESSES` (`opentine/redact/harnesses.py`). Claude Code stream-json and OpenTine's claude-code adapter blobs (records keyed by `event` instead of `type`): `rate_limit_event` records are dropped; `system`/`init` (and an adapter `init` event) keeps only `model`, `tools`, `permissionMode` and `cwd` (as `<CWD>`), so skills, plugins, slash commands, capability flags, socket paths, `served_by`, `inference_geo` and `memory_paths` go; `session_id`/`sessionId`, `request_id` (`req_...`), message `uuid`s, `inference_geo` in `usage` blocks and `persistedOutputPath` are removed at any depth, except inside a tool's `input`/`parameters`; OTel `{"key", "value"}` attributes named by one of those keys are removed, and a `gen_ai.prompt` value holding a capture is scrubbed; a session UUID in a `.claude/projects/<p>/<uuid>/` path becomes `<SESSION>`. Works on JSON lines, one JSON document, or a JSON blob whose strings hold the capture; a record counts only when its kind (`type` or `event`) is the harness's and it carries a session id, so other JSON is untouched, and untouched lines keep their bytes | removed; each record or key counts once |

Left alone on purpose: `pnpm@10.33.0`, `ms@4.0.0`, `@click.option`,
`@types/node`, `lodash@npm:4.17.21`, `icon@2x.png`, `x@w.shape`,
`user@localhost`, `git@github.com:org/repo`, `/var/homebrew`, `/homework`,
`https://example.com/Users/list`. `tests/test_redaction_paths_emails.py`
holds the full table of true and false positives, `tests/test_publish_line_starts.py` the starts behind an escape or sign; `tests/test_redaction_review.py`
the red-team rows. Tree entry names are redacted too (re-sorted; a clash refuses
the copy). A blob that was JSON is read again after redaction, and a copy in
which it would no longer parse is refused.

Not caught: base64 or otherwise encoded text inside tool output, an address
split across lines, lookalike letters other than `＠`, lowercase `/users/<u>`,
and a bare login name outside the forms above.

Replacements contain no quote or backslash, so JSON stays JSON; two object
keys that would collapse into one refuse the copy. The copy is rebuilt and
checked like any other (`validate_run_graph`, signed record over the pack),
and `bundle create` prints `redaction: {ruleset, objects: {oid: {kind: n}},
totals}`. `tine repo op log --redact` applies the same rules to what it prints; the
op log on disk is hash-chained and is never rewritten. Stored objects are
unchanged: write-side redaction remains credentials only.

## Detectors

Every detector is a pattern that proposes a candidate and a validator that
confirms it (`opentine/_pii_ids.py`). Earlier detectors win overlaps.

| Detector | Pattern | Validator |
|---|---|---|
| `email` | RFC 5322 local part `@` dotted domain | no leading, trailing or doubled dots; label hyphens |
| `iban` | country, check digits, 4-character groups | the country's ISO 13616 length and ISO 7064 mod 97-10 |
| `card` | 13-19 digits, optional space or dash groups | issuer prefix (Visa, Mastercard, Amex, Discover, Diners, JCB) and Luhn |
| `gov-id:us-ssn` | `NNN-NN-NNNN` | SSA rules: area not 000, 666 or 9xx; group not 00; serial not 0000; published samples refused |
| `gov-id:uk-nino` | two letters, six digits, A-D | HMRC prefix letters and excluded pairs (so the specimen `QQ123456C` is not a hit) |
| `gov-id:es-dni` | DNI `NNNNNNNNL` or NIE `[XYZ]NNNNNNNL` | mod 23 check letter |
| `phone` | E.164 with `+`, or NANP | 10-15 digits; without `+` only the NANP shape, area and exchange not starting 0/1 |
| `address` | US-style street number, name and suffix (optionally unit, city, state, ZIP); UK postcode | none (shape only) |

## The classifier layer

Patterns find what has a shape. The classifier layer finds what has a meaning,
and is pluggable but always local. `--classifier` (or `OPENTINE_PII_CLASSIFIER`)
takes:

* `rules` (default) — `rules/1`, a small cue-word classifier shipped with
  opentine: a capitalised name after `my name is`, `Name:`, `Dear`, `Patient:`,
  `Customer:`, `Signed` or an honorific (`person`), and a date after `DOB`,
  `date of birth` or `born on` (`dob`). Its spans are reported as
  `classifier:person` and `classifier:dob`.
* `none` — patterns only.
* `MODULE:ATTR` — any object importable on this machine with a `name` and a
  `classify(text)` method returning `(start, end, kind)` triples. A spec that
  looks like a URL is refused; there is no remote classifier and no option to
  add one.

A local NER model plugs in through that interface. For example, with spaCy's
`en_core_web_sm` model installed locally:

```python
# my_pii.py
import spacy

class SpacyNer:
    name = "spacy/en_core_web_sm"

    def __init__(self):
        self.nlp = spacy.load("en_core_web_sm")  # loaded from disk, never fetched

    def classify(self, text):
        return [(e.start_char, e.end_char, "person")
                for e in self.nlp(text).ents if e.label_ == "PERSON"]
```

`tine redact check --pii --classifier my_pii:SpacyNer` then records
`classifier: "spacy/en_core_web_sm"` in each report.

## Recall and precision

Measured on the labelled fixture corpus `tests/fixtures/pii/corpus.jsonl`
(39 lines of agent-transcript-style text, with hard negatives: timestamps,
versions, hashes, Luhn-invalid numbers, bad IBAN check digits, invalid SSN
areas, wrong DNI letters, specimen ids), with the default `rules/1`
classifier. A hit counts only when its kind and exact text match a label.
`python scripts/pii_eval.py` prints this table and a test holds it to the code.

<!-- pii-eval:begin -->
| Detector | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| `address` | 4 | 2 | 1 | 0.667 | 0.800 |
| `card` | 3 | 0 | 0 | 1.000 | 1.000 |
| `classifier:dob` | 1 | 0 | 0 | 1.000 | 1.000 |
| `classifier:person` | 4 | 1 | 1 | 0.800 | 0.800 |
| `email` | 5 | 0 | 0 | 1.000 | 1.000 |
| `gov-id:es-dni` | 2 | 0 | 0 | 1.000 | 1.000 |
| `gov-id:uk-nino` | 2 | 0 | 0 | 1.000 | 1.000 |
| `gov-id:us-ssn` | 1 | 0 | 0 | 1.000 | 1.000 |
| `iban` | 3 | 0 | 0 | 1.000 | 1.000 |
| `phone` | 6 | 0 | 1 | 1.000 | 0.857 |
| **all** | 31 | 3 | 3 | 0.912 | 0.912 |
<!-- pii-eval:end -->

Known misses, kept in the corpus on purpose: national phone numbers without a
country code outside the NANP (`020 7946 0958`), non-US street addresses
(`12 Rue de Rivoli`), names with no cue word (`Contact Bob Smith`), and
capitalised phrases that look like streets (`2 Fast Way tests`) or follow a
cue (`Dear Team`). The corpus is small; read the numbers as a regression
floor, not as a claim about your data.

## Hybrid search

```text
tine repo search QUERY --hybrid [--embedder hash|MODULE:ATTR] [--json]
pip install 'opentine[embed]'   # optional: numpy for the similarity scan
```

`--hybrid` fuses two rankings by reciprocal rank fusion (`1 / (60 + rank)`
summed over the lists a run appears in, ties by run id): the FTS5 BM25 ranking
of the derived search index and the cosine ranking of a derived embedding
index at `.tine/index/embed.sqlite` (format `opentine-embed/1`). The same
filters as a plain search then apply (`--model`, `--min-score`,
`--signed-only`, `--include-unsuccessful`), so `--hybrid` changes order and
recall, never what a filter admits.

* **Redacted text only.** A run's indexed text goes through the credential
  ruleset and then the PII detectors and classifier before it is embedded.
* **Derived.** Delete the file and the next `--hybrid` search writes it again.
  Vectors are keyed by run and embedder name, and runs the index has not seen
  are embedded at query time. The FTS5 index is written when missing.
* **Local embedders.** The default, `hash` (`hash-ngram/1`), hashes words and
  character trigrams into 256 signed buckets: standard library, deterministic,
  good at spelling overlap, blind to meaning. `MODULE:ATTR` (or
  `OPENTINE_EMBEDDER`) names any local object with `name`, `dim` and
  `embed(texts) -> list[list[float]]`, such as an adapter around a
  sentence-transformers model loaded from disk. URLs are refused.

`--json` adds `hybrid: true` and `embedder` to the `tine-search-results-1`
output.
