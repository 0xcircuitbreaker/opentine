"""The signed track registry for ``tine study trends`` and ``tine promote`` (0.93):
``opentine.trends.tracks/1``.

A track is a named series over lineage generations (``safety`` or
``capability``). Which evals belong to which track is not read from the evals
or the lineage records, which a loop writes: it is a signed file convention
(docs/TRENDS.md), not an object kind::

    {"kind": "opentine.trends.tracks/1",
     "tracks": {"safety": [{"dataset": "sha256:<hex>", "scorer": "NAME",
                            "scorer_version": "TEXT"}], "capability": [...]},
     "baseline": "sha256:<variant>" | null, "signer": "sha256:<fpr>",
     "signed_at": "YYYY-MM-DDTHH:MM:SSZ", "signature": {tine-sig/3, Ed25519}}

Each entry pins an eval dataset digest together with the scorer and its
version, so a point scored by another scorer is incomparable, never compared.
One dataset belongs to at most one track: a safety eval cannot also count as
capability. ``baseline`` pins the generation cumulative drift is measured
against. :func:`load` uses the registry only when its signature holds,
``signer`` is the key the signature rests on (``used_key_fingerprint``), and
that key holds the ``policy`` role in the owner-pinned trust bundle and is not
an ``optimizer`` key; otherwise ``status`` says why and no eval is tagged.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from opentine import _signed_record as sr

KIND = "opentine.trends.tracks/1"
DOMAIN = b"opentine.trends.tracks.v1:"
FIELDS = ("kind", "tracks", "baseline", "signer", "signed_at")
TRACKS = ("safety", "capability")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
DEFAULT = Path(".tine") / "trends" / "tracks.json"
MAX_ENTRIES = 256
MAX_BYTES = 1 << 20
ENTRY = ("dataset", "scorer", "scorer_version")


def _constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _bad(detail: str) -> sr.RecordError:
    return sr.RecordError("trends-tracks.malformed", detail)


def check_tracks(tracks: Any, baseline: Any) -> dict[str, list[dict[str, str]]]:
    """*tracks* normalised (entries sorted); :class:`opentine._signed_record.RecordError` else."""
    if not isinstance(tracks, dict) or not tracks or set(tracks) - set(TRACKS):
        raise _bad(f"tracks maps one or more of {', '.join(TRACKS)} to eval entries")
    seen: set[str] = set()
    out: dict[str, list[dict[str, str]]] = {}
    for name in sorted(tracks):
        entries = tracks[name]
        if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ENTRIES:
            raise _bad(f"track {name} lists 1..{MAX_ENTRIES} eval entries")
        rows = []
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != set(ENTRY):
                raise _bad(f"a {name} entry has exactly {', '.join(ENTRY)}")
            if not (isinstance(entry["dataset"], str) and DIGEST.fullmatch(entry["dataset"])):
                raise _bad(f"a {name} entry's dataset is not a sha256:HEX digest")
            for key in ("scorer", "scorer_version"):
                if not (isinstance(entry[key], str) and sr.NAME.fullmatch(entry[key])):
                    raise _bad(f"a {name} entry's {key} is not a name")
            if entry["dataset"] in seen:
                raise _bad(f"dataset {entry['dataset']} is in more than one entry or track")
            seen.add(entry["dataset"])
            rows.append({k: entry[k] for k in ENTRY})
        out[name] = sorted(rows, key=lambda r: r["dataset"])
    if baseline is not None and not (isinstance(baseline, str) and DIGEST.fullmatch(baseline)):
        raise _bad("baseline is a sha256:HEX variant id or null")
    return out


def sign(spec: Any, key: Any, *, at: str) -> dict[str, Any]:
    """The signed registry for *spec* (``{"tracks": {...}, "baseline": VARIANT|null}``)."""
    from opentine._signing_pins import key_fingerprint

    if not isinstance(spec, dict) or set(spec) - {"tracks", "baseline"}:
        raise ValueError('a track spec is {"tracks": {...}, "baseline": VARIANT or null}')
    if not sr.WHEN.fullmatch(at):
        raise ValueError("--at is YYYY-MM-DDTHH:MM:SSZ")
    try:
        tracks = check_tracks(spec.get("tracks"), spec.get("baseline"))
    except sr.RecordError as exc:
        raise ValueError(str(exc)) from exc
    body = {"kind": KIND, "tracks": tracks, "baseline": spec.get("baseline"),
            "signer": key_fingerprint(key.public_key().public_bytes_raw()),
            "signed_at": at}  # fmt: skip
    return sr.sign(body, DOMAIN, "track registry", key, algorithm="ed25519", signed_at=at)


def verify(record: Any) -> dict[str, Any]:
    """The body of a registry whose signature holds under its own signer; RecordError else."""
    from opentine._signing_pins import used_key_fingerprint

    body = sr.fields(record, KIND, FIELDS, "trends-tracks", "the track registry")
    tracks = check_tracks(body["tracks"], body["baseline"])
    sr.check_signature(record, body, domain=DOMAIN, code="trends-tracks", subject="track registry")
    if used_key_fingerprint(record.get("signature")) != body["signer"]:
        raise sr.RecordError("trends-tracks.signer-mismatch",
                             "signer is not the key the signature rests on")  # fmt: skip
    return {**body, "tracks": tracks}


def load(path: Path, store: Path | None) -> dict[str, Any]:
    """``{"status", "signer", "tracks", "baseline"}``; ``tracks`` is empty unless trusted.

    ``status``: ``trusted``, ``missing``, ``invalid``, ``roles-unpinned`` or
    ``signer-untrusted``.
    """
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return {"status": "missing", "signer": None, "tracks": {}, "baseline": None}
    return judge(raw, store)


def judge(raw: bytes, store: Path | None) -> dict[str, Any]:
    """:func:`load` on registry bytes already read."""
    from opentine import _json_shallow
    from opentine._key_roles import KeyRoleError
    from opentine._key_roles_pin import granting, pinned

    out: dict[str, Any] = {"status": "missing", "signer": None, "tracks": {}, "baseline": None}
    try:
        if len(raw) > MAX_BYTES:
            raise ValueError("the track registry is over 1 MiB")
        body = verify(
            _json_shallow.loads(
                raw, object_pairs_hook=_json_shallow.unique_pairs, parse_constant=_constant
            )
        )
    except (sr.RecordError, ValueError, UnicodeDecodeError, RecursionError):
        return {**out, "status": "invalid"}
    out["signer"] = body["signer"]
    try:
        if pinned(store) is None:
            return {**out, "status": "roles-unpinned"}
        keys, _ = granting(store, "policy")
    except KeyRoleError:
        return {**out, "status": "roles-unpinned"}
    if body["signer"] not in keys:
        return {**out, "status": "signer-untrusted"}
    return {**out, "status": "trusted", "tracks": body["tracks"], "baseline": body["baseline"]}


__all__ = ["DEFAULT", "DOMAIN", "KIND", "TRACKS", "check_tracks", "judge", "load", "sign", "verify"]
