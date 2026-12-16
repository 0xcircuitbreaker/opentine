"""Short ids keep twelve digest characters on v3 ``type:sha256:<hex>`` ids."""

from __future__ import annotations

from opentine import short_id
from opentine.core import Step, StepKind

DIGEST_A = "0123456789abcdef" * 4
DIGEST_B = "0" + ("fedcba9876543210" * 4)[1:]


def test_a_v3_id_drops_its_type_and_hash_name_prefix():
    assert short_id(f"run:sha256:{DIGEST_A}") == DIGEST_A[:12]
    assert short_id(f"step:sha256:{DIGEST_B}") == DIGEST_B[:12]
    # A bare hex id (pre-v3) keeps the plain prefix.
    assert short_id(DIGEST_A) == DIGEST_A[:12]


def test_distinct_v3_ids_get_distinct_short_ids():
    assert short_id(f"run:sha256:{DIGEST_A}") != short_id(f"run:sha256:{DIGEST_B}")


def test_the_step_property_uses_the_same_rule():
    step = Step(id=f"step:sha256:{DIGEST_A}", kind=StepKind.model, parent_ids=[], inputs={})
    assert step.short_id == DIGEST_A[:12]
