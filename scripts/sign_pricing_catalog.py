"""Sign a pricing snapshot without ever placing the private key in the repository.

    python scripts/sign_pricing_catalog.py CATALOG --key KEY.pem --key-id ID [--at DATE]

``scripts/check_pricing_catalog.py`` runs first, for the given date (default: today,
UTC). If it finds anything, nothing is signed and the file is left as it was.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from datetime import UTC, date, datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from opentine._canon import _canonical_bytes, atomic_write_text  # noqa: E402
from opentine.billing._catalog_verify import SCHEME_V2, signed_message  # noqa: E402
from scripts.check_pricing_catalog import EXCEPTIONS, check, load_exceptions  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("catalog", type=Path)
    parser.add_argument("--key", required=True, type=Path, help="Ed25519 private PEM outside git")
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--at", type=date.fromisoformat, help="release date, default today (UTC)")
    parser.add_argument("--exceptions", type=Path, default=EXCEPTIONS)
    args = parser.parse_args(argv)

    raw = args.catalog.read_text(encoding="utf-8")
    data = json.loads(raw)
    at = args.at or datetime.now(UTC).date()
    problems = check(data, at, exceptions=load_exceptions(args.exceptions))
    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        print(f"not signed: {len(problems)} problem(s) on {at}", file=sys.stderr)
        return 1
    body = {key: value for key, value in data.items() if key not in {"catalog_id", "signature"}}
    digest = hashlib.sha256(_canonical_bytes(body)).hexdigest()
    private = serialization.load_pem_private_key(args.key.read_bytes(), password=None)
    if not isinstance(private, Ed25519PrivateKey):
        raise TypeError("catalog signing key is not Ed25519")
    message = signed_message(SCHEME_V2, body)
    signature = base64.b64encode(private.sign(message)).decode("ascii")
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

    raw, id_count = re.subn(
        r'(?m)^  "catalog_id": "[^"]+",$',
        f'  "catalog_id": "sha256:{digest}",',
        raw,
    )
    raw, key_count = re.subn(
        r'(?m)^    "key_id": "[^"]+",$',
        f'    "key_id": "{args.key_id}",',
        raw,
    )
    raw, algorithm_count = re.subn(
        r'(?m)^    "algorithm": "[^"]+",$',
        f'    "algorithm": "{SCHEME_V2}",',
        raw,
    )
    raw, signature_count = re.subn(
        r'(?m)^    "value": "[^"]+"$',
        f'    "value": "{signature}"',
        raw,
    )
    if (id_count, algorithm_count, key_count, signature_count) != (1, 1, 1, 1):
        raise ValueError("catalog signature fields were not unique")
    atomic_write_text(args.catalog, raw, fsync=True)
    print(f"catalog_id=sha256:{digest}")
    print(f"key_id={args.key_id}")
    print(f"public_key={base64.b64encode(public).decode('ascii')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
