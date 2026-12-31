"""A trust bundle's pins hold for a ``tine bundle`` file, as they do for a ``.tine``.

``tests/data/pinned_bundles.json`` holds a trust bundle that pins one signer and
bundle files signed by that key, by another, by both or by nobody. The TS
command line answers it in ``ts/verifier/test/bundlepins.test.ts`` and the
committed browser verifier here.
"""

from __future__ import annotations

import base64
import contextlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _bundle
from opentine._signing_pins import key_fingerprint
from opentine._trust_bundle import sign
from opentine.redact import derive
from opentine.repo import Repo
from opentine.repository._sig_sidecar import add_signatures
from opentine.repository._tlog_note import vkey_for
from tests._bundle_corpus import _ed25519_block, _run

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "data" / "pinned_bundles.json"
UI = ROOT / "opentine" / "data" / "ui"
NODE = shutil.which("node")
NAME = "owner.example/trust"
CHECK = """
import { readFileSync } from "node:fs";
import { bytesSource, openTrustBundle, verifyBundle } from "./tine-verifier.js";
const held = JSON.parse(readFileSync(process.argv[1], "utf8"));
const bytes = (text) => Uint8Array.from(Buffer.from(text, "base64"));
const { pins } = openTrustBundle(bytes(held.trust_bundle), held.owner_vkey);
const out = {};
for (const [name, row] of Object.entries(held.bundles)) {
  const pinned = await verifyBundle(bytesSource(bytes(row.data)), { pins });
  const plain = await verifyBundle(bytesSource(bytes(row.data)));
  out[name] = { ok: pinned.ok, code: pinned.code, plain: plain.ok,
    unchecked: pinned.checks.filter((c) => c.state === "unchecked").map((c) => c.name) };
}
console.log(JSON.stringify(out));
"""


def _key(seed: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


def build(base: Path) -> dict:
    owner, good, other = _key(41), _key(42), _key(43)
    pin = key_fingerprint(good.public_key().public_bytes_raw())
    note = sign({"trust_bundle": 1, "serial": 1, "issued_at": "2026-01-01T00:00:00Z",
                 "trust_policy": {"pin": [pin]}}, owner, NAME)  # fmt: skip
    rows: dict[str, dict] = {}

    def add(name: str, data: bytes, code: str | None) -> None:
        text = base64.b64encode(data).decode("ascii")
        rows[name] = {"data": text, "ok": code is None, "code": code}

    refused = "bundle.signer-unpinned"
    signed = (("pinned", [good], None), ("other", [other], refused),
              ("both", [other, good], None), ("unsigned", [], refused))  # fmt: skip
    for name, signers, code in signed:
        repo = Repo.init(base / name)
        root = _run(repo, name)
        if signers:
            add_signatures(repo, root, None, [_ed25519_block(root, key) for key in signers])
        add(name, _bundle.create(repo, ["heads/main"]), code)
    repo = Repo.init(base / "mixed")  # one pinned run does not vouch for the next
    for ref, key in (("heads/main", good), ("heads/more", other)):
        root = _run(repo, ref, ref=ref)
        add_signatures(repo, root, None, [_ed25519_block(root, key)])
    add("mixed", _bundle.create(repo, None), refused)
    public = Repo.init(base / "public")
    run = _run(public, "public")
    for name, key, code in (("copy-pinned", good, None),
                            ("copy-other", other, "bundle.redacted-public-failed")):  # fmt: skip
        data = derive.public_bundle(public, "heads/main", run, key, algorithm="ed25519")
        add(name, data, code)
    return {"about": "bundle files under a trust bundle's pins (ts and browser); regenerate "
                     "with python -m tests.test_bundle_pins",
            "owner_vkey": vkey_for(NAME, owner.public_key().public_bytes_raw()),
            "trust_bundle": base64.b64encode(note).decode("ascii"), "bundles": rows}  # fmt: skip


def test_the_fixture_is_well_formed_and_holds_every_answer(tmp_path) -> None:
    held, fresh = json.loads(FIXTURE.read_bytes()), build(tmp_path)
    assert held["owner_vkey"] == fresh["owner_vkey"]
    for name, row in fresh["bundles"].items():
        assert {k: held["bundles"][name][k] for k in ("ok", "code")} == {
            "ok": row["ok"],
            "code": row["code"],
        }
        assert _bundle.verify(base64.b64decode(held["bundles"][name]["data"])).refs


@pytest.mark.parametrize("name, code", [("pinned", 1), ("copy-pinned", 0), ("copy-other", 1)])
def test_a_key_that_checks_nothing_in_a_bundle_fails(tmp_path, name, code) -> None:
    from opentine import cli

    row = json.loads(FIXTURE.read_bytes())["bundles"][name]
    (tmp_path / "x.bundle").write_bytes(base64.b64decode(row["data"]))
    (tmp_path / "key.pub").write_text(_key(42).public_key().public_bytes_raw().hex(), "ascii")
    argv = ["bundle", "verify", str(tmp_path / "x.bundle")]
    cli.main(argv)  # without a key: the bundle itself holds
    with pytest.raises(SystemExit) if code else contextlib.nullcontext():
        cli.main([*argv, "--pubkey", str(tmp_path / "key.pub")])


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_browser_verifier_applies_pins_to_a_bundle_file() -> None:
    argv = [NODE, "--input-type=module", "-e", CHECK, FIXTURE.as_posix()]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=120, cwd=UI)
    assert done.returncode == 0, done.stderr
    found, held = json.loads(done.stdout), json.loads(FIXTURE.read_bytes())["bundles"]
    assert {n: (r["ok"], r["code"]) for n, r in found.items()} == {
        n: (r["ok"], r["code"]) for n, r in held.items()
    }
    assert all(row["plain"] for row in found.values())  # without pins nothing changes


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as where:
        FIXTURE.write_bytes((json.dumps(build(Path(where)), indent=1) + "\n").encode())
    sys.stdout.write(f"{FIXTURE}\n")
