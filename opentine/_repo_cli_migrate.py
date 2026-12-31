"""The key flags of ``tine repo migrate --to-v3``, checked the way ``tine verify`` checks them.

The verb had none, so a signed source always imported as ``no-key`` although
``--allow-unverified`` promised a signature check. ``--key-env`` / ``--key-file``
/ ``--pubkey`` / ``--trust-embedded-key`` now make the source's signature a
condition of the import (``migrate_v2``'s strict mode), and ``--pin`` restricts
a trust-on-first-use check to the pinned keys, as on ``verify``; the import is
then checked against the key that passed the pin. A key whose window refuses the
signature (``tine key revoke``) is refused here too.
"""

from __future__ import annotations

import argparse
from typing import Any

from opentine._key_lifecycle_verify import enforce, settle, windows
from opentine._repo_cli_keys import verification_keys, verification_pins
from opentine._signing_keys import SignatureError
from opentine.commands.verify_report import read_once
from opentine.core import Run


def migration_keys(args: argparse.Namespace) -> dict[str, Any]:
    """``migrate_v2``'s key arguments; a source failing its pin or window is refused here."""
    keys = verification_keys(args)
    pins = verification_pins(args)
    if args.allow_unverified or not any(value for value in keys.values()):
        return keys
    found = Run.verify_signature(read_once(args.source), pins=pins, **keys)
    result = enforce(settle(found, windows(args)))
    if not result.ok and (pins or found.ok):  # without a pin, migrate_v2 words the rest
        raise SignatureError(f"refusing to migrate: {result.reason} (state={result.state})")
    # ``migrate_v2`` reads the source again: hand it the key of the block that passed
    # here, not "trust whatever key is embedded", so a file swapped in between cannot
    # be imported under someone else's signature.
    if pins and keys["public_key"] is None:
        if result.block is None:
            raise SignatureError("refusing to migrate: no signature block was checked")
        keys = {**keys, "public_key": result.block["public_key"], "trust_embedded": False}
    return keys


__all__ = ["migration_keys"]
