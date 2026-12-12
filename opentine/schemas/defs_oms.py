"""JSON Schema for ``tine export oms sign --json`` and ``tine export oms verify --json`` (0.95).

The bundle itself is an OMS (OpenSSF Model Signing) Sigstore bundle, an export
listed in docs/EXPORTS.md, not an object kind. ``oms-cert.*`` codes belong to
``tine export oms verify`` only; they are never ``tine verify`` codes.
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import BOOL, INT, STR, closed, doc, strs

_HEAD = {"schema": {"const": "tine-cli-oms/1"}}
_HEX = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
_DIGEST = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
_CHECKS = ["malformed", "unsupported", "not-certificate", "receipt", "signature", "chain",
           "window", "identity", "unordered", "root-mismatch", "missing-file", "extra-file",
           "digest-mismatch"]  # fmt: skip
CODES = {"enum": ["oms-cert.verified", *(f"oms-cert.{c}" for c in _CHECKS)]}
_SIGN = closed(["command", "schema", "ok", "out", "sha256", "model", "root_digest", "files",
                "ignore_paths", "used_key_fingerprint", "payload_sha256"], {
    **_HEAD, "command": {"const": "oms sign"}, "ok": BOOL, "out": STR, "sha256": _HEX,
    "model": STR, "root_digest": _DIGEST, "files": INT, "ignore_paths": strs(),
    "used_key_fingerprint": _DIGEST, "payload_sha256": _HEX})  # fmt: skip
_IDENTITY = closed(["issuer", "san"], {"issuer": STR, "san": strs()})
_VERIFY = closed(["command", "schema", "bundle", "ok", "code", "reason"], {
    **_HEAD, "command": {"const": "oms verify"}, "bundle": STR, "ok": BOOL, "code": CODES,
    "reason": STR, "model": STR, "root_digest": _DIGEST, "files": INT, "ignore_paths": strs(),
    "identity": _IDENTITY,
    "integrated_time": STR, "log_index": INT, "verified_at": STR})  # fmt: skip
SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-oms-1": doc("tine-cli-oms-1", "tine export oms sign / tine export oms verify",
        "OMS model signing with an ECDSA P-256 key, and offline verification of a "
        "certificate OMS bundle under supplied trust roots, a pinned issuer and identity, "
        "and an injected clock. `tine verify` never reads the verify result.",
        {"anyOf": [_SIGN, _VERIFY]}),
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {"oms sign": "tine-cli-oms-1", "oms verify": "tine-cli-oms-1"}

__all__ = ["CODES", "COMMAND_SCHEMAS", "SCHEMAS"]
