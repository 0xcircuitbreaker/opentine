"""0.93: case-sensitive vendor key shapes keep random base64 out of redaction.

Under ``(?i)`` the AWS access-key shape matched ``ASia`` followed by sixteen
letters or digits in any case, which a random base64 string holds about once in
tens of thousands. A stop channel's verifier key is such a string and rides in
every continue proof: redacted before signing, the proof no longer named its
channel, ``tine stop status`` refused it and the reference loop's first step was
a ``fleet-stop`` with no scores. The seed below gives a channel key with that
run (``+ASiaXSE52fvfbNzAGCAP...``), so the loop meets it every time.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from opentine.redaction import redact_text
from opentine.repository import _tlog_note

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
if str(EXAMPLES) not in sys.path:
    sys.path.insert(0, str(EXAMPLES))

from reference_loop import loop as L  # noqa: E402
from reference_loop.models import StubModel  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

SEED = "5ba81da13ba8024ddd97bfe792591dee8afaa09db39e9fd2d9d8c2f23572306a"
VKEY = "opentine-stop/reference+a30d8da5+ASiaXSE52fvfbNzAGCAPxhVw1Jrv+a85mOiPO8dktYWE"


def _fixed_key() -> tuple[str, str]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(SEED))
    return SEED, key.public_key().public_bytes_raw().hex()


def test_the_seed_gives_the_mixed_case_channel_key():
    assert _tlog_note.vkey_for("opentine-stop/reference", bytes.fromhex(_fixed_key()[1])) == VKEY


LOOKALIKES = [VKEY, "x aSiAQWERTYUIOPASDFGH y", "AizaSyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStU"]
SECRETS = ["AKIAIOSFODNN7EXAMPLE", "ASIAQWERTYUIOPASDFGH", "AIzaSyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStU"]


@pytest.mark.parametrize("text", LOOKALIKES)
def test_mixed_case_lookalikes_are_kept(text):
    assert redact_text(text) == text


@pytest.mark.parametrize("secret", SECRETS)
def test_real_key_shapes_are_still_redacted(secret):
    assert secret not in redact_text(f"value {secret} end")


def test_a_channel_key_that_looks_like_an_aws_id_does_not_stop_the_loop(tmp_path, monkeypatch):
    monkeypatch.setattr(_tlog_note, "generate_ed25519", _fixed_key)
    model = StubModel(hack_at=None, regress_at=None)
    report = L.run_loop(tmp_path, steps=1, model=model)
    row = report["steps"][0]
    assert "stopped" not in row and row["scores"]["holdout"] > 0
