"""The hub index: an opt-in listing built from feeds, rebuildable byte-identically (0.99).

:func:`build` reads hub records (:mod:`opentine._hub_records`) from feed files
and, optionally, from the ones held in a repository, and keeps:

* a **listing** only when its signature verifies under the key its signer
  field names and that key is a ``publisher`` in *this* subscriber's pinned
  trust bundle (open join, per-subscriber trust: another node's trust list
  never widens this one);
* minus every listing a trusted **delist** names: one signed by a pinned
  ``moderator`` (one revoked since as well), or by the listing's own signer;
* with a count of the distinct verifying signers that **reported** it.

Anything else in a feed (unlisted runs, verdicts, other attestations, records
that do not verify) is ignored, so nothing reaches the index unless someone
listed it. The index holds no path, clock or source order: records are
de-duplicated by digest and sorted, and :func:`encode` is canonical JSON, so the
same records give the same bytes on every node, whatever order the feeds
arrive in.

A feed file is JSON: a checkpointed ``tine feed show`` snapshot (read by
:mod:`opentine._hub_feeds`), or one attestation payload, a list of them, or an object
whose ``entries`` list holds payloads (each optionally wrapped as
``{"attestation": payload}``); a directory is read recursively (``*.json``).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine import _hub_records as hr
from opentine import _json_shallow

INDEX = "opentine.hub.index"
MAX_FILE_BYTES = 16 << 20
MAX_FILES = 10_000
MAX_RECORDS = 100_000


def _payloads(value: Any) -> list[Any]:
    if isinstance(value, dict) and isinstance(value.get("entries"), list):
        value = value["entries"]
    items = value if isinstance(value, list) else [value]
    return [i["attestation"] if isinstance(i, dict) and "attestation" in i else i for i in items]


def _files(paths: list[Path], missing: list[Path]) -> list[Path]:
    out: list[Path] = []
    for path in paths:
        if path.is_dir():
            out += sorted(p for p in path.rglob("*.json") if p.is_file())
        elif path.is_file():
            out.append(path)
        else:
            missing.append(path)  # an offline node's feed: counted, never fatal
        if len(out) > MAX_FILES:
            raise hr.HubError("hub.too-large", f"more than {MAX_FILES} feed files")
    return out


def read_feeds(paths: list[Path]) -> tuple[list[dict[str, Any]], int]:
    """``(hub record payloads, unreadable or missing files)`` from the feeds at *paths*."""
    found, bad, _snapshots = read_feed_files(paths)
    return found, bad


def read_feed_files(
    paths: list[Path],
) -> tuple[list[dict[str, Any]], int, list[tuple[Path, bytes]]]:
    """:func:`read_feeds`, with checkpointed feed snapshots set aside (:mod:`_hub_feeds`)."""
    from opentine._hub_feeds import is_snapshot

    found: list[dict[str, Any]] = []
    snapshots: list[tuple[Path, bytes]] = []
    missing: list[Path] = []
    files = _files(paths, missing)
    bad = len(missing)
    for path in files:
        try:
            with path.open("rb") as handle:
                raw = handle.read(MAX_FILE_BYTES + 1)
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError("too large")
            doc = _json_shallow.loads(raw, object_pairs_hook=_json_shallow.unique_pairs)
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            bad += 1
            continue
        if is_snapshot(doc):
            snapshots.append((path, raw))
            continue
        for payload in _payloads(doc):
            claim = payload.get("claim") if isinstance(payload, dict) else None
            if isinstance(claim, dict) and claim.get("convention") in hr.CONVENTIONS:
                found.append(payload)
        if len(found) > MAX_RECORDS:
            raise hr.HubError("hub.too-large", f"more than {MAX_RECORDS} hub records")
    return found, bad, snapshots


def trust(store: Path | None) -> tuple[set[str], set[str]]:
    """``(publisher keys, moderator keys)`` of this subscriber's pinned bundle.

    A moderator only ever takes away, so one revoked since still counts.

    Fails closed: with no pinned publisher nothing could ever be listed, so
    building an index is refused rather than silently empty.
    """
    from opentine._key_roles_pin import blocking, granting

    publishers, why = granting(store, hr.PUBLISHER)
    if not publishers:
        raise hr.HubError("hub.unpinned", f"no trusted publisher: {why}")
    return publishers, blocking(store, hr.MODERATOR)


def _subject(claim: dict[str, Any]) -> tuple[str, str, str]:
    return claim["kind"], claim["item"], claim["digest"]


def build(payloads: list[dict[str, Any]], publishers: set[str],
          moderators: set[str]) -> dict[str, Any]:  # fmt: skip
    """The index of *payloads* under this subscriber's trust."""
    records: dict[str, tuple[dict[str, Any], str, str]] = {}
    for payload in payloads:
        claim, signer = hr.opened(payload)
        if claim is not None:
            records[hr.digest(payload)] = (claim, signer, hr.signed_at(payload))
    listings = {d: r for d, r in records.items()
                if r[0]["convention"] == hr.LISTING and r[1] in publishers}  # fmt: skip
    delisted: set[str] = set()
    banned: set[tuple[str, str, str]] = set()
    reports: dict[str, set[str]] = {}
    for claim, signer, _at in records.values():
        target = str(claim.get("listing"))
        listed = records.get(target)
        if claim["convention"] == hr.DELIST and signer in moderators and listed and (
                listed[0]["convention"] == hr.LISTING):  # fmt: skip
            # Nor does a relisting undo moderation, or a revoked key of the first publisher.
            banned.add(_subject(listed[0]))
        if target not in listings:
            continue
        if claim["convention"] == hr.DELIST and signer == listings[target][1]:
            delisted.add(target)
        elif claim["convention"] == hr.REPORT:
            reports.setdefault(target, set()).add(signer)
    delisted |= {d for d, r in listings.items() if _subject(r[0]) in banned}
    entries = []
    for name, (claim, signer, at) in listings.items():
        if name not in delisted:
            entries.append({"listing": name, "kind": claim["kind"], "item": claim["item"],
                            "digest": claim["digest"], "title": claim["title"],
                            "tags": claim["tags"], "publisher": signer, "listed_at": at,
                            "reports": len(reports.get(name, ()))})  # fmt: skip
    entries.sort(key=lambda e: (e["kind"], e["item"], e["listing"]))
    return {"index": INDEX, "entries": entries, "delisted": sorted(delisted)}


def encode(index: dict[str, Any]) -> bytes:
    """The index's bytes: canonical JSON and one newline (what every rebuild writes)."""
    from opentine.kernel import canonical_json

    return canonical_json(index) + b"\n"


_ENTRY = {"listing": str, "kind": str, "item": str, "digest": str, "title": str,
          "tags": list, "publisher": str, "listed_at": str, "reports": int}  # fmt: skip


def _entry_ok(entry: Any) -> bool:
    return (isinstance(entry, dict) and set(entry) == set(_ENTRY)
            and all(type(entry[k]) is t for k, t in _ENTRY.items())
            and all(isinstance(t, str) for t in entry["tags"]))  # fmt: skip


def load(path: Path) -> dict[str, Any]:
    """A written index, refused unless it is exactly an index :func:`encode` would write."""
    raw = Path(path).read_bytes()
    try:
        doc = _json_shallow.loads(raw, object_pairs_hook=_json_shallow.unique_pairs)
        ok = (isinstance(doc, dict) and set(doc) == {"index", "entries", "delisted"}
              and doc["index"] == INDEX and isinstance(doc["entries"], list)
              and all(_entry_ok(e) for e in doc["entries"])
              and isinstance(doc["delisted"], list) and encode(doc) == raw)  # fmt: skip
    except (ValueError, TypeError, UnicodeDecodeError):
        ok = False
    if not ok:
        raise hr.HubError("hub.bad-index", f"{Path(path).as_posix()} is not a hub index")
    return doc


def search(index: dict[str, Any], text: str = "", kind: str | None = None,
           tag: str | None = None) -> list[dict[str, Any]]:  # fmt: skip
    """Entries whose title, item or a tag contains *text* (case-insensitive), in index order."""
    needle = text.casefold()
    out = []
    for entry in index["entries"]:
        hay = [entry["title"], entry["item"], *entry["tags"]]
        if kind and entry["kind"] != kind or tag and tag not in entry["tags"]:
            continue
        if not needle or any(needle in str(h).casefold() for h in hay):
            out.append(entry)
    return out


__all__ = ["INDEX", "build", "encode", "load", "read_feed_files", "read_feeds", "search", "trust"]
