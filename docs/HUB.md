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
| `opentine.hub.delist` | `listing`, `reason` | a pinned `moderator` key, or the key that signed the listing |

A record is named by its digest: `sha256` over the canonical JSON of the whole
signed payload. A feed carries the payload unchanged, so every node names a
record the same way. The signer field must name the key that signed.

## Commands

```
tine hub list ITEM --kind run|verdict --title T [--tag TAG]... --key KEY [--at TIME] --repo PATH
tine hub list - --kind eval --eval DIR --title T [--tag TAG]... --key KEY --repo PATH
tine hub report LISTING --reason T [--feed PATH]... --key KEY --repo PATH
tine hub delist LISTING --reason T [--feed PATH]... --key KEY --repo PATH
tine hub records [--output FILE] --repo PATH
tine hub index [--feed PATH]... [--no-local] [--output FILE] --repo PATH
tine hub search [TEXT] --index FILE [--kind K] [--tag TAG]
```

`hub list` refuses with a command-level code:

| Code | When |
| --- | --- |
| `hub.private` | the repository's project record is not `public` |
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
