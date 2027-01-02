"""The key windows an owner signs into a trust bundle, answered alike by every reader.

``tests/data/key_windows.json`` holds trust bundles whose trust policy pins a key and limits
it, one signed run per case, and the verdict ``tine verify --policy`` gives under the same
policy. The TS verifier answers it in ``ts/verifier/test/lifecycle.test.ts``, the committed
browser verifier here. It lives outside the frozen conformance families.
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _trust_bundle, _trusted_root
from opentine._key_lifecycle import check_table, parse_time, stamp
from opentine._key_lifecycle_verify import Windows, enforce, settle
from opentine._key_roles import ROLES
from opentine._pyz import _delegation as _pyz_delegation
from opentine._pyz._gitobj import Refused
from opentine._signing_pins import key_fingerprint
from opentine._signing_v4 import sign_artifact_v4, verify_artifact_v4
from opentine._trust_bundle import _TOP, BundleError, open_bundle, sign, validate
from opentine.repository._tlog_note import vkey_for
from tests.conformance.cases_sig_v4 import V4_DOC

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "data" / "key_windows.json"
UI = ROOT / "opentine" / "data" / "ui"
NODE = shutil.which("node")
NAME = "owner.example/trust"
OWNER, ONE, TWO = bytes([41]) * 32, bytes([42]) * 32, bytes([43]) * 32  # as pinned_bundles.json
#: Spellings of one instant and of no instant at all.
TIMES = ("2026-06-01T00:00:00Z", "2026-06-01 02:00:00+02:00", "20260601T000000Z",
         "2026-06-01T00:00:00.1234567Z", "2026-05-31T18:30-05:30", "2024-02-29T00:00:00Z",
         "2026-02-30T00:00:00Z", "2026-06-01T25:00:00Z", "2026-06-01T00:00:00", "2026-0601T00:00Z",
         "2026-06-01", "soon", "", "0001-01-01T00:00:00Z", "0999-12-31T23:59:59Z",
         "0000-12-31T23:59:59-23:59", "2026-06-01T00:00:00 Z", "2026-06-01T00:00:00+05:30:15.5",
         "2026-W10-1T00:00:00Z", "2026-06-01T24:00:00Z", "2026-06-01T00:00:00z",
         "2026-06-01t00:00:00,5+05:30:15")  # fmt: skip
#: A small valid part of every kind a trust bundle may hold beside its trust policy.
PARTS = {
    "log_keys": [], "admission_policies": {}, "witness_network": None,
    "oversight": {"version": 1, "tiers": {"high": {"k": 2}}},
    "monitors": {"version": 1}, "tripwires": {"version": 1, "required": True},
    "custody": {"version": 1, "k": 2}, "data": {"version": 1}, "governance": {"version": 1, "k": 2},
}  # fmt: skip
CHECK = """
import { readFileSync } from "node:fs";
import { bytesSource, openTrustBundle, verifyArtifact, verifyBundle } from "./tine-verifier.js";
const held = JSON.parse(readFileSync(process.argv[1], "utf8"));
const files = JSON.parse(readFileSync(process.argv[2], "utf8")).bundles;
const bytes = (text) => Uint8Array.from(Buffer.from(text, "base64"));
const trust = (name) => openTrustBundle(bytes(held.trust_bundles[name]), held.owner_vkey);
const out = { cases: {}, files: {}, shapes: {} };
for (const [name, row] of Object.entries(held.shapes)) {
  try {
    openTrustBundle(bytes(row.note), held.owner_vkey);
    out.shapes[name] = true;
  } catch (exc) {
    out.shapes[name] = exc.code === "trust-bundle.invalid" ? false : String(exc);
  }
}
for (const row of held.cases) {
  const signatures = row.blocks.map((name) => held.blocks[name]);
  const raw = Buffer.from(JSON.stringify({ ...held.document, signatures }));
  const found = await verifyArtifact(new Uint8Array(raw), "x", trust(row.trust));
  out.cases[row.id] = [found.ok, found.signature.state, found.signature.reason];
}
for (const row of held.files) {
  const { pins, lifecycle } = trust(row.trust);
  const found = await verifyBundle(bytesSource(bytes(files[row.file].data)), { pins, lifecycle });
  out.files[`${row.file}.${row.trust}`] = [found.ok, found.code];
}
console.log(JSON.stringify(out));
"""


def _raw(seed: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


PIN = {"one": key_fingerprint(_raw(ONE)), "two": key_fingerprint(_raw(TWO))}


def _policies() -> dict[str, dict[str, Any]]:
    def pinned(*names: str, **window: str) -> dict[str, Any]:
        return {"pin": [PIN[n] for n in names], "key_lifecycle": {PIN["one"]: window}}

    return {
        "open": {"pin": [PIN["one"]]},
        "revoked": pinned("one", revoked_at="2026-06-01T00:00:00Z"),
        "revoked-later": pinned("one", revoked_at="2099-01-01T00:00:00+02:00"),
        "revoked-one-of-two": pinned("one", "two", revoked_at="2026-06-01T00:00:00Z"),
        "revoked-unpinned": {"key_lifecycle": {PIN["one"][7:].upper(): {
            "revoked_at": "2026-06-01T00:00:00Z", "successor": PIN["two"]}}},
        "window": pinned("one", not_before="2026-01-01T00:00:00Z",
                         not_after="2026-06-01T00:00:00.900Z"),
    }  # fmt: skip


def _shapes() -> dict[str, dict[str, Any]]:
    """Payloads with one key role or one part each, and a few every reader refuses."""
    roles = {"key_roles": {"version": 1, "roles": {}}}
    base = {"trust_bundle": 1, "serial": 1, "issued_at": "2026-01-01T00:00:00Z",
            "trust_policy": {"pin": [PIN["one"]]}}  # fmt: skip
    out = {f"role {role}": {**base, "key_roles": {"version": 1, "roles": {role: [PIN["one"]]}}}
           for role in (*ROLES, "unknown")}  # fmt: skip
    out |= {f"part {n}": {**base, n: part} for n, part in PARTS.items() if part is not None}
    out |= {f"part {n} 2": {**base, n: {**PARTS[n], "version": 2}}
            for n, part in PARTS.items() if part and "version" in part}  # fmt: skip
    marked = {"key_lifecycle": {"\ufeff" + PIN["one"]: {}}}
    spaced = {"key_lifecycle": {f" \x1f{PIN['one']}\n": {}}}
    return {**out, "part unknown": {**base, "unknown": {"version": 1}},
            "no roles": {**base, **roles},
            "empty policy": {**base, "trust_policy": {}},
            "marked name": {**base, "trust_policy": marked},
            "spaced name": {**base, "trust_policy": spaced}}  # fmt: skip


def _shape(payload: dict[str, Any], owner: Ed25519PrivateKey) -> dict[str, Any]:
    """*payload* signed without a check, and whether ``tine trust bundle verify`` takes it."""
    try:
        good = validate(payload) is payload
    except BundleError:
        good = False
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(_trust_bundle, "validate", lambda payload: payload)
        note = sign(payload, owner, NAME)
    return {"note": base64.b64encode(note).decode("ascii"), "opens": good}


def _expect(signatures: list[dict], policy: dict[str, Any]) -> list[Any]:
    """What ``tine verify --policy`` decides: the pins, then the key's window."""
    found = verify_artifact_v4({**V4_DOC, "signatures": signatures}, trust_embedded=True,
                               pins=frozenset(policy.get("pin", ())))  # fmt: skip
    held = Windows((check_table(policy.get("key_lifecycle", {})),))
    done = enforce(settle(found, held))
    return [done.ok, done.state, done.reason]


def _when(text: str) -> str | None:
    try:
        moment = parse_time(text)
    except ValueError:
        return None
    return f"{stamp(moment)} {moment.microsecond}"


def build() -> dict[str, Any]:
    def block(seed: bytes, at: str | None) -> dict[str, Any]:
        return sign_artifact_v4(V4_DOC, seed, algorithm="ed25519", signed_at=at)

    blocks = {
        "early": block(ONE, "2025-12-31T23:59:59Z"),
        "inside": block(ONE, "2026-06-01T00:00:00Z"),
        "late": block(ONE, "2026-06-01T02:00:01+02:00"),
        "odd": block(ONE, "yesterday"),
        "untimed": {k: v for k, v in block(ONE, None).items() if v is not None},
        "two": block(TWO, "2026-07-01T00:00:00Z"),
    }
    policies = _policies()
    lists = [[name] for name in blocks] + [["late", "inside"], ["inside", "two"], ["two", "inside"]]
    cases = [{"id": f"{'+'.join(names)}.{trust}", "blocks": names, "trust": trust,
              "expect": _expect([blocks[n] for n in names], policy)}
             for names in lists for trust, policy in policies.items()]  # fmt: skip
    gone, copy = "bundle.signer-withdrawn", "bundle.redacted-public-failed"
    files = [("pinned", "open", None), ("pinned", "revoked", gone),
             ("both", "revoked", "bundle.signer-unpinned"),
             ("pinned", "revoked-unpinned", gone), ("both", "revoked-one-of-two", None),
             ("both", "revoked-unpinned", None), ("unsigned", "revoked-unpinned", None),
             ("copy-pinned", "open", None), ("copy-pinned", "revoked", copy),
             ("copy-pinned", "revoked-unpinned", copy)]  # fmt: skip
    owner = Ed25519PrivateKey.from_private_bytes(OWNER)
    notes = {}
    for name, policy in policies.items():
        payload = {"trust_bundle": 1, "serial": 1, "issued_at": "2026-01-01T00:00:00Z",
                   "trust_policy": policy}  # fmt: skip
        notes[name] = base64.b64encode(sign(payload, owner, NAME)).decode("ascii")
    return {"about": "verdicts under the key windows of a trust bundle (py, ts and browser); "
                     "files names rows of pinned_bundles.json; regenerate with "
                     "python -m tests.test_key_windows_fixture",
            "owner_vkey": vkey_for(NAME, _raw(OWNER)), "trust_bundles": notes,
            "document": V4_DOC, "blocks": blocks, "cases": cases,
            "files": [{"file": f, "trust": t, "code": c} for f, t, c in files],
            "shapes": {name: _shape(payload, owner) for name, payload in _shapes().items()},
            "times": {text: _when(text) for text in TIMES}}  # fmt: skip


def _fixture() -> dict[str, Any]:
    return json.loads(FIXTURE.read_bytes())


def test_the_fixture_is_current_and_holds_each_answer() -> None:
    held = _fixture()
    assert held == json.loads(json.dumps(build()))
    reasons = {row["expect"][2].split(":")[0] for row in held["cases"]}
    assert {"ok", "ok (pinned key)", "lifecycle.revoked-unverified-time", "lifecycle.expired",
            "lifecycle.not-yet-valid"} <= reasons  # fmt: skip
    now = datetime(2026, 6, 1, tzinfo=UTC)
    for name, note in held["trust_bundles"].items():
        payload = open_bundle(base64.b64decode(note), held["owner_vkey"], now=now)
        assert payload["trust_policy"] == _policies()[name]


@pytest.mark.parametrize("text", TIMES)
def test_every_python_reader_takes_the_same_times(text) -> None:
    for read in (_trusted_root._time, _pyz_delegation.parse_time):
        try:
            found = read(text, "time")
        except (ValueError, Refused):
            found = None
        assert (None if found is None else f"{stamp(found)} {found.microsecond}") == _when(text)


@pytest.mark.parametrize("year", ["0001", "0999"])
def test_a_window_in_an_early_year_is_judged_and_not_an_error(year) -> None:
    edge = f"{year}-01-01T00:00:00Z"
    signed = [build()["blocks"]["inside"]]
    ok = _expect(signed, {"pin": [PIN["one"]], "key_lifecycle": {PIN["one"]: {"not_before": edge}}})
    assert ok[0] and ok[2] == "ok (pinned key)"
    done = _expect(
        signed, {"pin": [PIN["one"]], "key_lifecycle": {PIN["one"]: {"not_after": edge}}}
    )
    assert not done[0] and done[2].endswith(f"is after not_after {edge}")


def test_every_role_and_part_of_a_bundle_is_in_the_fixture() -> None:
    shapes = _fixture()["shapes"]
    assert set(PARTS) | {"trust_bundle", "serial", "issued_at", "expires_at", "trust_policy",
                         "key_roles"} == _TOP  # fmt: skip
    opens = {name for name, row in shapes.items() if row["opens"]}
    assert opens == {f"role {role}" for role in ROLES} | {"no roles", "spaced name"} | {
        f"part {name}" for name, part in PARTS.items() if part is not None
    }


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_browser_verifier_applies_the_key_windows_of_a_bundle() -> None:
    files = ROOT / "tests" / "data" / "pinned_bundles.json"
    argv = [NODE, "--input-type=module", "-e", CHECK, FIXTURE.as_posix(), files.as_posix()]
    done = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", timeout=120,
                          cwd=UI)  # fmt: skip
    assert done.returncode == 0, done.stderr
    found, held = json.loads(done.stdout), _fixture()
    assert found["cases"] == {row["id"]: row["expect"] for row in held["cases"]}
    assert found["shapes"] == {name: row["opens"] for name, row in held["shapes"].items()}
    assert found["files"] == {
        f"{r['file']}.{r['trust']}": [r["code"] is None, r["code"]] for r in held["files"]
    }


if __name__ == "__main__":
    FIXTURE.write_bytes((json.dumps(build(), indent=1, sort_keys=True) + "\n").encode())
    sys.stdout.write(f"{FIXTURE}\n")
