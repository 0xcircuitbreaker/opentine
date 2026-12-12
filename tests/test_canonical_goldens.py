"""Golden bytes for every canonical JSON encoder and file hasher.

These pin the exact output each implementation produced before the shared
helpers were consolidated (``opentine._canon_json``). Signatures, digests and
content addresses are computed over these bytes, so a refactor must leave every
entry below unchanged. Regenerate only for a deliberate, versioned format change.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from opentine import (
    _evidence_report,
    _explain,
    _oms_sign,
    _transcript_embed,
    _tuf_meta,
    _webhook_sig,
    kernel,
)
from opentine._canon import _canonical_bytes
from opentine._hec._strict_json import canonical_v2
from opentine.mcp import tool_pins as _mcp_tool_pins
from opentine.monitors import rule as _monitor_rule
from opentine.monitors.mcp import _line

GOLDENS_FILE = Path(__file__).parent / "fixtures" / "canonical_goldens.json"
GOLDENS: dict[str, str] = json.loads(GOLDENS_FILE.read_text("utf-8"))

CASES: dict[str, Any] = {
    "empty_dict": {},
    "empty_list": [],
    "empty_string": "",
    "key_order": {"b": 1, "a": 2, "B": 3, "_": 4, "aa": 5, "10": 6, "9": 7},
    "nested": {"z": {"y": [1, {"x": [], "w": {}}], "v": None}, "u": [True, False, None]},
    "unicode": {"name": "café 日本 ß", "emoji": "\U0001f600", "rtl": "א"},
    "escapes": {"q": 'a"b\\c', "ctl": "\x00\x01\t\n\r\x1f\x7f", "slash": "/", "ls": " "},
    "unicode_key": {"é": 1, "e": 2, "\U0001f600": 3},
    "floats": {"a": 1.5, "b": -0.0, "c": 1e100, "d": 1e-7, "e": 0.1, "f": 3.0, "g": 2.5e-308},
    "large_ints": {"big": 2**64 + 1, "neg": -(2**63), "max53": 2**53, "zero": 0},
    "nan": {"x": float("nan")},
    "inf": {"x": float("inf"), "y": float("-inf")},
    "bools_none": {"t": True, "f": False, "n": None},
    "list_mixed": {"l": [3, "2", 1.0, [None], {"k": "v"}]},
    "deep": {"a": {"b": {"c": {"d": {"e": {"f": [[[["deep"]]]]}}}}}},
}

IMPLS = {
    "webhook_sig.canonical_body": _webhook_sig.canonical_body,
    "oms_sign.payload_bytes": _oms_sign.payload_bytes,
    "evidence_report.canonical": lambda v: _evidence_report.canonical(v).encode("utf-8"),
    "monitor_rule.canonical": _monitor_rule.canonical,
    "explain.canonical": _explain.canonical,
    "hec.canonical_v2": canonical_v2,
    "canon._canonical_bytes": _canonical_bytes,
    "kernel.canonical_json": kernel.canonical_json,
    "tuf_meta.canonical": _tuf_meta.canonical,
    "mcp_tool_pins.canonical": _mcp_tool_pins.canonical,
    "transcript_embed.digest_of": lambda v: _transcript_embed.digest_of(v).encode("ascii"),
    "monitor_mcp._line.nl": lambda v: _line(v, b"{}\n"),
    "monitor_mcp._line.bare": lambda v: _line(v, b"{}"),
}


def run(impl: str, case: str) -> str:
    try:
        out = IMPLS[impl](CASES[case])
    except Exception as exc:  # the refusal is part of the pinned behaviour
        return f"raises {type(exc).__name__}"
    return out.hex()


@pytest.mark.parametrize("key", sorted(GOLDENS))
def test_canonical_bytes_are_unchanged(key: str) -> None:
    impl, case = key.split("/", 1)
    assert run(impl, case) == GOLDENS[key]


def test_every_impl_and_case_is_pinned() -> None:
    assert set(GOLDENS) == {f"{i}/{c}" for i in IMPLS for c in CASES}


SHA_INPUTS = [b"", b"abc", bytes(range(256)) * 9000]  # the last spans several 1 MiB chunks


@pytest.mark.parametrize("data", SHA_INPUTS, ids=["empty", "abc", "multi_chunk"])
def test_sha256_file_variants_agree(tmp_path: Path, data: bytes) -> None:
    from opentine import _audit_kit_parts, _export_dsse

    path = tmp_path / "blob"
    path.write_bytes(data)
    want = hashlib.sha256(data).hexdigest()
    assert _export_dsse.sha256_file(path) == want
    assert _export_dsse.sha256_file(str(path)) == want
    assert _audit_kit_parts.sha256_file(path) == want
