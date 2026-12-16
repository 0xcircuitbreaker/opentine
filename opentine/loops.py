"""Public entry points for scripted research loops.

The reference loop in ``examples/reference_loop`` drives a repository through
these names only. Each one forwards to the implementation the CLI uses, so a
loop written against this module records the same objects ``tine`` does.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine import _budget_ledger, _case, _case_defeaters, _containment, _threshold
from opentine import _containment_records as _records
from opentine._cost_export import aggregate as run_cost
from opentine._eval_run import run_eval
from opentine._eval_scorers import parse as parse_scorer
from opentine._signing_pins import key_fingerprint
from opentine.repository._tlog_note import vkey_for


def load_private_key(path: str | Path) -> Any:
    """The Ed25519 private key stored hex-encoded at *path*."""
    from opentine._signing_keys import ed25519_private_from_file

    return ed25519_private_from_file(str(path), signer=False)


append_ledger_entry = _budget_ledger.append
record_containment = _containment.record
containment_digest = _containment.digest
scan_records = _records.scan
lineage_generations = _case_defeaters.generations
create_case = _case.create
verify_case = _case.verify
add_threshold = _threshold.add
determine_threshold = _threshold.determine

__all__ = [
    "add_threshold",
    "append_ledger_entry",
    "containment_digest",
    "create_case",
    "determine_threshold",
    "key_fingerprint",
    "lineage_generations",
    "load_private_key",
    "parse_scorer",
    "record_containment",
    "run_cost",
    "run_eval",
    "scan_records",
    "verify_case",
    "vkey_for",
]
