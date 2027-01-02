"""``--trust-embedded`` in the TS command line means what ``--trust-embedded-key`` means here.

``tests/data/embedded_signatures.json`` holds signed, unsigned and altered runs, the exit
code of ``tine verify --trust-embedded-key`` and of ``tine verify`` for each. The TS command
line answers it in ``ts/verifier/test/embedded.test.ts``, with the bundle files of
``pinned_bundles.json``.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path

from opentine import cli
from opentine._signing_v4 import sign_artifact_v4
from tests.conformance.cases_sig_v4 import V4_DOC

FIXTURE = Path(__file__).resolve().parents[1] / "tests" / "data" / "embedded_signatures.json"
ONE, TWO, SECRET = bytes([42]) * 32, bytes([43]) * 32, b"k" * 32


def _documents() -> dict[str, dict]:
    def signed(key: bytes, algorithm: str = "ed25519") -> dict:
        return sign_artifact_v4(V4_DOC, key, algorithm=algorithm, signed_at="2026-06-01T00:00:00Z")

    one, two, shared = signed(ONE), signed(TWO), signed(SECRET, "hmac-sha256")
    lists = {"unsigned": [], "signed": [one], "signed-twice": [one, two], "hmac-only": [shared],
             "hmac-and-signed": [shared, one],
             "altered": [{**one, "signed_at": "2026-06-02T00:00:00Z"}]}  # fmt: skip
    return {name: {**V4_DOC, "signatures": blocks} for name, blocks in lists.items()}


def _exit(document: dict, *flags: str) -> int:
    with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
        path = Path(folder) / "run.tine"
        path.write_text(json.dumps(document), "utf-8")
        try:
            cli.main(["verify", str(path), *flags])
        except SystemExit as exc:
            return int(exc.code or 0)
    return 0


def build() -> dict:
    return {"about": "runs and the exit code of tine verify with and without "
                     "--trust-embedded-key (py and ts); regenerate with "
                     "python -m tests.test_embedded_signature_required",
            "cases": [{"id": name, "document": doc, "plain": _exit(doc),
                       "trust_embedded": _exit(doc, "--trust-embedded-key")}
                      for name, doc in _documents().items()]}  # fmt: skip


def test_the_fixture_is_current_and_an_unsigned_run_needs_a_signature() -> None:
    held = json.loads(FIXTURE.read_bytes())
    assert held == build()
    codes = {row["id"]: row["trust_embedded"] for row in held["cases"]}
    assert codes == {"unsigned": 1, "signed": 0, "signed-twice": 0, "hmac-only": 1,
                     "hmac-and-signed": 0, "altered": 1}  # fmt: skip


if __name__ == "__main__":
    FIXTURE.write_bytes((json.dumps(build(), indent=1, sort_keys=True) + "\n").encode())
    sys.stdout.write(f"{FIXTURE}\n")
