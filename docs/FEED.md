# Verified-results feed and hub

A verified-results feed (0.99) lets independent groups publish eval verdicts,
witness them and subscribe to each other without a central authority. It adds
no object kind, wire format or `tine verify` code (docs/FREEZE.md): a feed is
an append-only list of **existing attestations** recorded in an
**existing transparency log** (`opentine-log/1`), whose signed checkpoint
witnesses cosign with the existing `cosignature/v1` lines.

```
tine feed publish ATTESTATION... [--list | --private] [--repo PATH] [--json]
tine feed show [--output FILE] [--repo PATH]
tine trust witness feed SNAPSHOT --key-file KEY --name NAME [--tier recomputed|attested]
                  [--log-vkey V] [--state DIR] [--repo PATH] [--output FILE] [--json]
tine feed cosign CHECKPOINT... [--repo PATH] [--json]
tine feed push URL [--token-env ENV] [--repo PATH] [--json]
tine feed subscribe SOURCE... [--log-vkey V]... [--witness-vkey V]... [--witnesses N]
                    [--token-env ENV | --source-token URL=ENV]... [--repo PATH] [--json]
tine feed status [--repo PATH] [--json]
tine hub verdicts [--query TEXT] [--write FILE] [--repo PATH] [--json]
tine hub delist-verdict VERDICT --reason TEXT [--repo PATH] [--json]
tine hub export --format hf-eval-results|eee [--bundle-url URL] [--output FILE] [--repo PATH]
```

## Publishing

`tine feed publish` appends attestation ids to the repository's feed log in
`.tine/feed/` (origin `opentine.feed/<16 hex>`, random per repository; the
log key is generated on first use). An entry is admitted only when its
attestation verifies with Ed25519, its `signer` is the key that signed it, and
it is not already in the feed (`feed.unsigned`, `feed.signer-unbound`,
`feed.duplicate`). Every entry is held under `feed:<origin>`, a hold that is
never released, so a prune or a loop can never delete what the feed serves.

`tine feed show` writes the snapshot subscribers read (`tine-cli-feed/1`): the
checkpoint with any merged cosignatures, the log's verifier key, the entries
and each attestation's stored bytes. `tine feed cosign` merges witnesses'
cosigned checkpoints, only when their body is the current checkpoint.

## Witnessing

`tine trust witness feed` runs the existing checkpoint witness on a snapshot: it
refuses a rollback or a fork against the last checkpoint it cosigned for the
feed (exit 4). The `attested` tier checks the log only. The `recomputed` tier
(the default) also checks that every entry's bytes hash to its id and that
every verdict verifies and is trusted under the witness's own trust bundle; one
entry that does not, and it cosigns nothing (`witness.refused`). The
cosignature line does not record the tier; each subscriber chooses which
witnesses it counts.

## Subscribing

Each source is a snapshot file or a `tine serve` tenant URL
(`.../v1/tenants/T`, read from `GET .../feed`). Sources are checked one by one,
so an offline source (`feed.unreachable`) never blocks the others and does not
fail the command. For a reachable source:

1. The log key is the one pinned with `--log-vkey` for that origin, else the
   key this node saw first (`tofu: true`); a different key is `feed.key-changed`.
2. The snapshot must be self-consistent: the checkpoint verifies, the entries
   are distinct attestation ids (`feed.replayed-entry`), as many as the
   checkpoint signs (`feed.truncated`), with its Merkle root (`feed.forged`).
3. It must extend the last checkpoint this node accepted: a smaller size is
   `feed.rollback`, another root at the same size or no RFC 9162 consistency
   proof is `feed.fork`. On any of these the node's state does not move.
4. Each verdict is checked under **this node's** trust list (owner decision
   D17: open join, per-subscriber trust). Its object must hash to its id
   (`verdict.forged`), its signature verify and its signer be the key that
   signed it (`verdict.signer-unbound`), and that key must be a pinned
   `verdict` or `scorer` key that is not also an optimizer key
   (`verdict.signer-untrusted`). With no pinned trust bundle nothing counts
   (`verdict.unpinned`, fail closed). A snapshot holding any
   `verdict.forged` entry is reported but not stored, so a forged copy of a
   feed never replaces the snapshot this node already accepted.
5. Witnesses count only when the key behind the `--witness-vkey` is a pinned
   `auditor` key that is not an optimizer key (`witness.unpinned`,
   `witness.optimizer`) and its cosignature verifies on this checkpoint. Each
   witness counts once: a key under two names or a name with two keys is
   `witness.duplicate`.
6. A trusted verdict with at least `--witnesses N` counted witnesses (default
   1; 0 counts the signer alone) is `federated`, otherwise `pending`
   (`verdict.quorum`). A verdict already federated from another feed is
   `replayed` there and counts once.

A bearer token goes to one server only. `--token-env ENV` works when every URL in the
list is on one server; with several, name each token's server with `--source-token
URL=ENV` (`feed.token-origin` otherwise, before anything is fetched). A token is sent
over `https://` or, past any proxy, to a loopback IP address such as `127.0.0.1` (`feed.token-insecure`), and `feed push` and
`feed subscribe` do not follow redirects: name the final URL.

The command exits 4 when any source is refused or any verdict is rejected.
State is `.tine/feed-subs/<sha256(origin)>.json`: a cache of what this node
accepted, rebuilt by subscribing again, next to the snapshot it accepted
(`<sha256(origin)>.snapshot`). The cache is unsigned, so the hub and exports
never trust it alone: they re-open the stored snapshot and re-run the verdict
and witness checks under the node's current trust bundle, and list a verdict
only when both agree (a missing snapshot lists nothing). All codes are
command-level.

## tine serve

`PUT /v1/tenants/T/feed` (the `update_ref` permission; `tine feed push`)
stores a snapshot after the same log checks a subscriber makes, with the log
key fixed by the tenant's first upload, and refuses entries whose bytes or
signatures do not verify (`409` with the `feed.*` or `verdict.*` code). The
server signs nothing and decides no trust. The accepted upload is an
`update_ref` audit row named `feed/<origin>`, so it is in the server's
transparency log. `GET /v1/tenants/T/feed` (`read_ref`) answers the stored
snapshot.

## Hub and moderation

Owner decision D18: listing is opt-in, moderation is report-and-delist, and
feeds are private by default. The policy is the same in `tine serve` and in a
hosted UI. `tine hub verdicts` (formerly `tine hub verdicts`) indexes only feeds whose publisher passed `--list`
and only their federated verdicts; `--query` filters by claim and target
text. `tine hub delist-verdict VERDICT --reason TEXT` (formerly `tine hub delist-verdict`) delists a verdict from this
node's index at once (the feed is untouched). The index holds no clock or host
data, so rebuilding it from the same feeds on any node gives the same bytes
(`--write FILE`).

`tine hub export` (formerly `tine hub export`) writes the same opted-in federated verdicts as Hugging Face `.eval_results`
or Every Eval Ever rows that link to the feed entry (docs/EXPORTS.md).

`tine hub verdicts` and `tine hub delist-verdict` index and delist federated verdicts on
one node. Signed, opt-in listings of runs, evals and verdicts, signed reports
and moderator delistings, and the index built from them are `tine hub`
(docs/HUB.md); its score exports are `tine export hf-eval-results|eee`.
