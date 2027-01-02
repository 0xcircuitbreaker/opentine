# Hub listings and the federated index

Since 0.99, `tine hub` builds an index of shared runs, evals and verdicts from
feeds. The hub is **private by default**: an item appears only after a key
the owner pinned as `publisher` signs a listing for it. Unlisted runs,
verdicts and other attestations that travel in a feed never reach an index.

The hub adds no object kind, wire format or `tine verify` code
(docs/FREEZE.md). Every record is an existing Ed25519 `attestation` under a
claim convention (`opentine-hub-record-1` in `docs/schemas`), held under the
never-released `hub:` prefix so that nothing a loop runs can delete it.

## Records

| Convention | Claim | Who may sign it |
| --- | --- | --- |
| `opentine.hub.listing` | `kind` (`run`, `eval`, `verdict`), `item`, `digest`, `title`, `tags`, `visibility` (always `public`) | a pinned `publisher` key that is not an optimizer key |
| `opentine.hub.report` | `listing` (its digest), `reason` | any key |
| `opentine.hub.delist` | `listing`, `reason` | a pinned `moderator` key (also after it was revoked), or the key that signed the listing |

A record is named by its digest: `sha256` over the canonical JSON of the whole
signed payload. A feed carries the payload unchanged, so every node names a
record the same way. The signer field must name the key that signed.

## Pin a publisher first

With no pinned publisher, `tine hub list` stops with `the publisher role is
unpinned`. Pin one with an owner-signed trust bundle:

1. Get the publisher key's fingerprint: it is the `key_id` line of
   `tine key show publisher.key`.
2. Name the keys in `.tine/key-roles.toml`. An entry is a `sha256:` fingerprint,
   or the public key as 64 hex digits. `moderator` is optional:

   ```toml
   version = 1

   [roles]
   publisher = ["sha256:<64 hex digits>"]
   moderator = ["sha256:<64 hex digits>"]
   ```
3. Sign those roles with the owner key, then pin the owner key outside the
   repository. `create` prints the value to pin:

   ```bash
   tine trust bundle create --key-file owner.key --name example.com/trust --serial 1 \
     --pin "$PUBLISHER_FP" --key-roles .tine/key-roles.toml --output .tine/trust-bundle.note
   export OPENTINE_TRUST_OWNER='example.com/trust+...'   # the "owner key to pin" line
   ```

`tine key lint` then prints `roles: pinned`. [EVALS-PROMOTION.md](EVALS-PROMOTION.md#pinning-the-key-roles-059)
has the rules for bundles. A repository needs no project record to list; if it
has one, its visibility must be `public` (`hub.private`).

## Commands

`ITEM` is a full run or attestation oid (`run:sha256:...`), not a ref such as
`heads/main`. `tine repo branch --json` lists the run each ref names.

```
tine hub list ITEM --kind run|verdict --title T [--tag TAG]... --key-file KEY [--at TIME] --repo PATH
tine hub list - --kind eval --eval DIR --title T [--tag TAG]... --key-file KEY --repo PATH
tine hub report LISTING --reason T [--feed PATH]... --key-file KEY --repo PATH
tine hub delist LISTING --reason T [--feed PATH]... --key-file KEY --repo PATH
tine hub records [--output FILE] --repo PATH
tine hub index [--feed PATH]... [--log-vkey VKEY]... [--no-local] [--output FILE] --repo PATH
tine hub search [TEXT] --index FILE [--kind K] [--tag TAG]
tine hub verdicts [--query TEXT] [--write FILE] --repo PATH
tine hub delist-verdict VERDICT --reason TEXT --repo PATH
tine hub export --format hf-eval-results|eee [--bundle-url URL] [--output FILE] --repo PATH
```

`hub verdicts`, `hub delist-verdict` and `hub export` work on the federated verdicts of
the feeds this node subscribed to (docs/FEED.md); they were `tine hub verdicts|report|export`,
which keep working as deprecated aliases and keep their `tine-cli-feed-hub/1` output.
`hub verdicts --json` (`tine-cli-hub-verdicts/1`) also lists, under `refused`, each
listed feed whose cached verdicts a recheck no longer confirms (`hub.feed-recheck`).

`hub list` refuses with a command-level code:

| Code | When |
| --- | --- |
| `hub.private` | the repository has a project record and it is not `public` |
| `hub.untrusted` | the key is not a pinned `publisher`, or it is an optimizer key |
| `hub.redaction` | the redactor would rewrite the title or a tag |
| `hub.no-item` | the run or attestation is not in this repository, or an eval's verdicts do not all verify under pinned eval signers |

A listing copies nothing from the item except its id and digest. Its title and
tags are written by the publisher, are bounded in length, and are checked by
the redactor.

`hub report` and `hub delist` need the listing, either held here or in a
`--feed` (`hub.no-listing`). Anyone may report. Only a moderator or the
listing's own publisher may delist (`hub.untrusted`). A report never removes a
listing: the index counts the distinct keys that reported it, and a moderator
decides whether to delist it.

`hub records` writes this repository's held hub records as one feed file,
`{"entries": [payload, ...]}`. `hub index` and `hub delist --feed` read this
layout, a single payload, or a list of payloads; a directory is read
recursively (`*.json`). Any non-hub entry in a feed is ignored. A feed that
cannot be read, or is not there (an offline node), is counted in `unreadable_feeds`
and changes nothing else.

### Checkpointed feeds and remembered delistings

A `--feed` file may also be a checkpointed feed: a `tine feed show` snapshot of a
feed whose entries are hub records (`tine feed publish OID`). `hub index` reads it
through the feed checkpoint code and refuses it, reporting `hub index: refused PATH:
CODE` on stderr and counting it in `unreadable_feeds`, when:

| Code | When |
| --- | --- |
| `hub.feed-unpinned` | its log key is not pinned by `--log-vkey`, a `tine feed subscribe` of that origin, or an earlier `hub index` |
| `hub.feed-optimizer` | its log key is an optimizer key in this repository's trust bundle |
| `feed.key-changed` | the snapshot names another log key than the pinned one |
| `feed.rollback`, `feed.fork`, `feed.truncated`, `feed.forged`, `feed.bad-checkpoint`, `feed.malformed` | it is smaller than, or not consistent with, the checkpoint this hub accepted before, or not self-consistent |

A refused feed adds no records and does not move the accepted checkpoint
(`.tine/hub-feeds/`). Every delisting `hub index` reads from any feed and
that a pinned publisher or moderator signed is remembered in `.tine/hub-feeds/delists.json` and applied on every later build,
so a feed that leaves a delisting out cannot bring the listing back (0.99.10).
Remembered delistings are re-verified like any other record; a delisting by
any other key is never remembered, so it cannot grow that file.

## The index

`hub index` keeps a listing when all of these hold:

1. its signature verifies under the key its signer field names;
2. that key is a `publisher` in *this* repository's pinned trust bundle;
3. no delisting it trusts names the listing, and no pinned `moderator` has
   delisted any listing of the same kind, item and digest (re-signing a
   moderated item does not bring it back; a publisher's own delisting covers
   only that listing).

A run or verdict listing's `digest` must be the digest in its `item` oid.

Joining is open, but each subscriber keeps its own trust list. A node never
inherits trust from another node's feed, so a listing by a key this node does
not pin is left out, even when another node indexes it. When no publisher is
pinned, the command fails closed with `hub.unpinned` and does not write an
empty index.

The index (`opentine-hub-index-1`) is canonical JSON followed by one newline.
It holds no paths, clock readings or source order. Records are de-duplicated
by digest and entries are sorted by kind, item and listing digest. The same
records under the same trust therefore give the same bytes on every node and
on every rebuild, whatever order the feeds arrive in and whether any feed is
offline. `hub search` reads only an index that is exactly what a rebuild
writes (`hub.bad-index`). That check does not prove the index matches the
feeds: rebuild the index to compare.

`--json` prints `tine-cli-hub/1`.

## Policy

The policy is the same wherever the hub runs:

- listing is opt-in, and items are private by default;
- moderation is report-and-delist, and both are signed and held;
- trust is per subscriber.

These commands do not serve feeds over the network and do not check feed
checkpoints. A node publishes the file `hub records` writes by any means it
already uses.
