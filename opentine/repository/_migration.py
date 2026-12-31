"""Strict conversion of portable v2 artifacts into v3 repository objects."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING, Any

from opentine._artifact_io import parse_artifact_json
from opentine.policies import run_redaction
from opentine.repository._migration_preflight import preflight_v2

if TYPE_CHECKING:
    from opentine.repository.runs import RunObjectResult
    from opentine.repository.store import Repo


#: The formats ``Run.save`` writes today: v5 by default, v4 under ``--for-legacy``.
#: The reader hands a v5 file over as the v4 document it spells (SPEC Part 10).
_BUNDLE_KINDS = frozenset({"tine-artifact/4", "tine-artifact/5"})
#: The verdict fields a repository stores. FROZEN: they are part of an object id.
_VERDICT_FIELDS = ("ok", "state", "algorithm", "key_id", "signer", "signed_at", "reason")


def _checked(data: dict[str, Any], label: str, *, strict: bool, keys: dict[str, Any]) -> Any:
    """The source's integrity and signature results; under *strict*, both must hold."""
    from opentine.graph import Run

    integrity = Run.verify_integrity(data)
    signature = Run.verify_signature(data, **keys)
    if strict:
        from opentine.signing import SignatureError

        if not integrity.ok:
            raise SignatureError(
                f"refusing to migrate a tampered {label} artifact: {integrity.reason}"
            )
        requested = keys["hmac_key"] is not None or keys["public_key"] is not None
        if (requested or keys["trust_embedded"]) and signature.state not in (
            "verified",
            "verified-tofu",
        ):
            raise SignatureError(
                f"refusing to migrate: signature not verified (state={signature.state})"
            )
    return integrity, signature


def _migrate_bundle(
    repo: Repo, data: dict[str, Any], *, ref: str | None, strict: bool,
    keys: dict[str, Any],
) -> RunObjectResult:  # fmt: skip
    """A format v4/v5 run: checked like a v2 source, then loaded and stored by put_run."""
    from opentine._graph_serde import load_run_data
    from opentine.graph import Run
    from opentine.repository.runs import put_run

    _checked(data, "v4/v5", strict=strict, keys=keys)
    # Run.load on the bytes already checked: the file is not read a second time.
    return put_run(repo, load_run_data(data, Run), ref=ref)


def migrate_v2(
    repo: Repo,
    path: str | Path,
    *,
    ref: str | None = None,
    hmac_key: bytes | None = None,
    public_key: Any | None = None,
    trust_embedded: bool = False,
    strict: bool = True,
) -> RunObjectResult:
    from opentine.graph import _run_from_dict
    from opentine.repository.runs import _put_run, read_artifact_bytes

    keys = {"hmac_key": hmac_key, "public_key": public_key, "trust_embedded": trust_embedded}
    raw = read_artifact_bytes(path)
    data = parse_artifact_json(raw)
    if not isinstance(data, dict):
        raise ValueError("v3 repository migration requires a .tine object")
    if data.get("kind") in _BUNDLE_KINDS:
        return _migrate_bundle(repo, data, ref=ref, strict=strict, keys=keys)
    if type(data.get("format_version")) is not int or data["format_version"] != 2:
        raise ValueError("v3 repository migration requires a .tine v2 source")
    integrity, signature = _checked(data, "v2", strict=strict, keys=keys)
    verification = {
        "integrity": asdict(integrity),
        "signature": {name: getattr(signature, name) for name in _VERDICT_FIELDS},
        "scope": "original-v2-artifact",
    }
    run = _run_from_dict(data)
    # The run's own RedactionPolicy.extra_secret_keys, exactly as put_run applies
    # it: migrating used to skip it, so the same run stored a field put_run
    # redacts, in a different object id. The raw legacy blob is unchanged.
    with run_redaction(run.policies):
        preflight_v2(repo, run, raw, verification, ref=ref)
        legacy_blob = repo.put("blob", raw, redact=False)
        return _put_run(
            repo,
            run,
            ref=ref,
            legacy_blob=legacy_blob,
            legacy_verification=verification,
        )
