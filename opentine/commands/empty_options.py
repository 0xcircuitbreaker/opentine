"""An option that names a key, a pin or a policy may not be empty.

``--pubkey "$KEY"`` with ``KEY`` unset passes an empty string. Read as "no key given", it
would turn a pinned check into an unpinned one that still exits 0, so it is a usage error.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

#: The ``dest`` of every option (or argument) that says whom or what to trust, or signs.
_TRUST = re.compile(
    r"(^|_)(key|key_file|key_fpr|key_roles|pubkey|vkey|pin|policy|policy_attestation|fulcio_root"
    r"|trusted_root|tuf_root|tsa_roots|trust_bundle|cert_identity|cert_identity_regexp"
    r"|cert_oidc_issuer|witness_files|witnesses)$"
)


def _empty(value: object) -> bool:
    return value == "" or isinstance(value, list) and "" in value


def refuse_empty(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """End with a usage error when a trust option was given an empty value."""
    for dest, value in vars(args).items():
        if _TRUST.search(dest) and _empty(value):
            typed = {word.partition("=")[0] for word in getattr(args, "tine_argv", ())}
            names = [f"--{dest.replace('_', '-')}", "--key-file", "--policy", "--proxy-pubkey"]
            name = next((n for n in names if n in typed), names[0])
            parser.error(f"{name} is empty: give it a value, or leave it out")


def refuse_repo_file(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """End with a usage error when ``--repo`` names a file: it is not the repository beside it."""
    for dest in ("repo", "source_repo"):  # `tine migrate --repo` is the second
        value = getattr(args, dest, None)
        if isinstance(value, str) and Path(value).is_file():
            parser.error(f"--repo {value} is a file, not a repository folder")


__all__ = ["refuse_empty", "refuse_repo_file"]
