# Compliance profiles (draft)

**Draft — not legal advice, pending counsel review.** The ROADMAP's 0.48
acceptance asks for an external counsel sign-off recorded in this repository.
**That sign-off is outstanding:** no counsel has reviewed these profiles, and
each one says so (`"counsel_review": "outstanding"`). Do not rely on them for a
legal opinion.

`tine safety compliance check RUN --profile NAME` reads one of these files and says,
for each requirement, whether the run's OpenTine evidence shows it
(`evidenced`), does not (`missing`), or whether no log can show it
(`out-of-scope`). See [CLI.md](../CLI.md#compliance-profiles-tine-safety-compliance-048)
and SPEC §12.5.

| Profile | Primary texts | Articles and rules cited |
|---|---|---|
| `fre-902` | US Federal Rules of Evidence | 902(13), 902(14), 901(a), 901(b)(9), 902(11), 803(6)(A)-(C) |
| `eu-ai-act` | Regulation (EU) 2024/1689 | Art. 12(1), 12(2)(a)-(c), 12(3)(a)-(d), 19(1)-(2), 26(1), (2), (4), (5), (6) |
| `eidas` | Regulation (EU) 910/2014 as amended by 2024/1183 | Art. 3(10), (11), (25), (26), (33), (48), (52); 25(1)-(2); 26(1)(a)-(d); 35(1)-(2); 36(1)(a), (b), (d); 41(1)-(2); 42; 45i; 45j; 45k(1)-(2); 45l |
| `gpai-cop-ss` | General-Purpose AI Code of Practice (2025), Safety and Security chapter | Measures 7.1, 7.3, 9.1, 9.3, 9.4, 10.1; Commitments 1-6 |
| `iso-42001` | ISO/IEC 42001:2023 | clauses 4-6, 7.5, 9.1, 9.2, 10.2; Annex A A.6.2.8, A.8.4 |
| `nist-ai-600-1` | NIST AI 600-1 (Generative AI Profile of AI RMF 1.0) | GOVERN 1.5, 1.6, 2-6; MEASURE 2.3, 4.2; MANAGE 4.3 |

The files are YAML in its JSON-compatible flow style (comment lines, then one
JSON object) so the standard library reads them; the schema is
`docs/schemas/opentine-compliance-profile-1.schema.json`. A profile maps
requirements to evidence; it never decides whether a system is "high-risk",
whether a signature is "qualified", or whether a record is admissible.

A requirement is `evidenced` only when every fact it lists is, and a fact read
from the verifier counts only when the whole `tine verify --offline` verdict is
`pass`: a tampered digest or a failing timestamp token leaves every
requirement `missing`. `signature.authenticated` needs the `signature` check
itself to pass under a supplied, pinned or HMAC key.

Also outstanding: the point numbers of definitions inserted into Art. 3 of
910/2014 by 2024/1183 (`3(48)` electronic archiving, `3(52)` electronic ledger)
have not been re-checked against the consolidated EUR-Lex text; counsel review
should confirm them.

**Long-term timestamps (RFC 4998 deferred to 1.1, decision D2).** No RFC 4998
evidence record is produced before 1.1. Every profile here carries the caveat
on timestamp renewal: up to 16 root-bound tokens; not a hash-tree renewal; does not survive a SHA-256 break. A requirement
evidenced by `timestamp` or by six-month retention relies on the RFC 3161
tokens and SHA-256 digests as they are; see FREEZE.md, "RFC 4998 evidence records".

To record a counsel review: the reviewer's name, date and scope go in this
file, and each reviewed profile's `counsel_review` becomes `recorded`.

**Profiles are mapping aids, not legal compliance (0.96).** The three
profiles added in 0.96 (`gpai-cop-ss`, `iso-42001`, `nist-ai-600-1`) map
controls to OpenTine records, including signed incident records
(`incident.records`, [INCIDENTS.md](../INCIDENTS.md)) and seeded report
samples (`report.sample`). Their measure, clause and subcategory numbers have
not been re-checked against the published texts. Every profile and every
report carries the notice "draft — not legal advice, pending counsel review";
an all-`evidenced` report says the listed records exist and verify, never that
a system is safe or compliant.

**Deferred: ISO/IEC 24970** (AI system logging). No profile ships until the
text can be read and cited; this is recorded here so its absence is not read
as coverage.

## Application dates

The `eu-ai-act` profile states no application date. The date from which
Art. 12, 19 and 26 apply to high-risk AI systems, and any later change to that
timetable, is **unconfirmed**: no source recorded in this repository confirms
it, so none is stated. Counsel review should supply the date and its source.
The incident deadline rules (`opentine/data/incident-rules`) likewise mark
every effective date `"date_status": "unconfirmed"` until reviewed.
