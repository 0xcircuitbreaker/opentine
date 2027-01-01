"""Refuse flags the chosen mode cannot honour instead of dropping them.

argparse advertises every flag a subcommand declares, but several subcommands
branch into modes that read only a subset: `tine run` wires the autosave and
harness flags only in its ``--harness`` branch, `tine fork` builds a harness
only with ``--prompt``, and `tine replay --inspect` just lists recorded steps.
A flag the active mode cannot honour has to be refused out loud.  Exiting 0
after writing the artifact somewhere other than the requested ``--save`` path
is a lie the user only discovers by listing the directory.

"Was this flag given?" is decided by comparing the parsed value against the
parser default, so a flag left alone never triggers a refusal.  The defaults
below mirror ``_cli_parser``; a regression test compares the two table by table
for every subcommand that declares the flag, so drift fails the suite instead
of silently turning "given" into "not given".
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable
from pathlib import Path

from opentine.commands.errors import USAGE, fail

# dest -> (option string, parser default)
FLAG_DEFAULTS: dict[str, tuple[str, object]] = {
    "action_policy": ("--action-policy", None),
    "agent": ("--agent", None),
    "allow_insecure": ("--allow-insecure", False),
    "api_key_env": ("--api-key-env", None),
    "autosave": ("--autosave", None),
    "autosave_interval": ("--autosave-interval", 0),
    "autosave_seconds": ("--autosave-seconds", 0.0),
    "base_url": ("--base-url", None),
    "cert_identity": ("--cert-identity", None),
    "cert_oidc_issuer": ("--cert-oidc-issuer", None),
    "compare": ("--compare", False),
    "compress": ("--compress", None),
    "ct_key": ("--ct-key", None),
    "cwd": ("--cwd", None),
    "ed25519_key_file": ("--ed25519-key-file", None),
    "edit_file": ("--edit-file", None),
    "endpoint": ("--endpoint", None),
    "force": ("--force", False),
    "fulcio_root": ("--fulcio-root", None),
    "fulcio_url": ("--fulcio-url", None),
    "harness": ("--harness", None),
    "hermetic": ("--hermetic", False),
    "harness_arg": ("--harness-arg", []),
    "harness_command": ("--harness-command", None),
    "harness_env": ("--harness-env", []),
    "harness_login_env": ("--harness-login-env", False),
    "harness_max_events": ("--harness-max-events", 10_000),
    "harness_max_line_bytes": ("--harness-max-line-bytes", 1_000_000),
    "harness_max_output": ("--harness-max-output", 4_000_000),
    "harness_timeout": ("--harness-timeout", 3_600.0),
    "attest": ("--attest", None),
    "attest_key": ("--attest-key", None),
    "identity_token": ("--identity-token", None),
    "ignore_cost_drift": ("--ignore-cost-drift", False),
    "in_place": ("--in-place", False),
    "json": ("--json", False),
    "key_env": ("--key-env", None),
    "key_file": ("--key-file", None),
    "keyless": ("--keyless", False),
    "locate": ("--locate", False),
    "min_fidelity": ("--min-fidelity", None),
    "mode": ("--mode", "cache"),
    "no_policy": ("--no-policy", False),
    "model": ("--model", None),
    "offline": ("--offline", False),
    "out": ("--output", None),
    "output": ("--output", None),
    "overwrite": ("--overwrite", False),
    "pin": ("--pin", None),
    "prompt": ("--prompt", None),
    "trust_recorded_prompt": ("--trust-recorded-prompt", False),
    "pub": ("--pub", None),
    "pubkey": ("--pubkey", None),
    "rekor": ("--rekor", None),
    "rekor_key": ("--rekor-key", None),
    "require_receipt": ("--require-receipt", False),
    "require_sct": ("--require-sct", False),
    "report": ("--report", None),
    "provenance_source": ("--source", None),
    "tsa_roots": ("--tsa-roots", None),
    "tsa_policy": ("--tsa-policy", None),
    "save": ("--save", None),
    "set": ("--set", []),
    "sign_key": ("--sign-key", None),
    "timestamp": ("--timestamp", False),
    "source_repo": ("--repo", None),
    "strict": ("--strict", False),
    "trust_embedded_key": ("--trust-embedded-key", False),
    "trusted_root": ("--trusted-root", None),
    "trust_policy": ("--policy", None),
    "unset_paths": ("--unset", []),
    "verify": ("--verify", False),
    "witnesses": ("--witnesses", None),
    "witness_vkey": ("--witness-vkey", None),
    "log_vkey": ("--log-vkey", None),
    # 0.97 mixed replay (opentine.commands.replay_mixed)
    "inspect": ("--inspect", False),
    "dry_run": ("--dry-run", False),
    "serve_recorded": ("--serve-recorded", None),
    "live": ("--live", None),
    "inject": ("--inject", []),
    "fault_seed": ("--seed", None),
    "seed_manifest": ("--seed-manifest", None),
}

AUTOSAVE_FLAGS = ("autosave", "autosave_interval", "autosave_seconds")

# Harness *configuration*: read only where a harness is actually constructed
# (``_cli_common._harness_from_args``), so meaningless in every other mode.
HARNESS_CONFIG_FLAGS = (
    "cwd",
    "harness_arg",
    "harness_command",
    "harness_env",
    "harness_login_env",
    "harness_max_events",
    "harness_max_line_bytes",
    "harness_max_output",
    "harness_timeout",
)

# Signature *key material*: ``verify_artifact`` consults exactly one of these, and
# the artifact under inspection picks which one — its ``alg`` selects the HMAC or
# the Ed25519 half, and --pubkey outranks --trust-embedded-key inside that half.
# Passing two therefore lets the file being checked decide which of the operator's
# keys is trusted, so a downgraded re-signing verifies against the weaker key.
KEY_MATERIAL_FLAGS = ("key_env", "key_file", "pubkey", "trust_embedded_key")


def given(
    args: argparse.Namespace, dests: Iterable[str], names: dict[str, str] | None = None
) -> list[str]:
    """Option strings among *dests* the user supplied (value differs from default).

    *names* spells a dest the way this command does, where that differs from the table.
    """
    supplied, from_policy = [], getattr(args, "policy_fields", ())
    for dest in dests:
        if dest in from_policy:  # a trust policy's field is not a flag the user typed
            continue
        flag, default = FLAG_DEFAULTS[dest]
        if getattr(args, dest, default) != default:
            supplied.append((names or {}).get(dest, flag))
    return sorted(supplied)


def refuse_unhonoured(
    args: argparse.Namespace,
    dests: Iterable[str],
    *,
    mode: str,
    hint: str,
    names: dict[str, str] | None = None,
) -> None:
    """Exit 2 (usage) naming the flags *mode* would otherwise ignore in silence."""
    flags = given(args, dests, names)
    if not flags:
        return

    verb = "has" if len(flags) == 1 else "have"
    fail(f"{', '.join(flags)} {verb} no effect {mode}. {hint}", USAGE)


def _require_output_slot(output: Path, force: bool) -> None:
    """Exit 1 rather than destroy an artifact the user did not name for replacement.

    The third refusal shape, and the one every artifact-writing verb shares:
    ``--force`` is the only way an existing file is overwritten.  It lives here,
    beside the other two, because ``_cli_render`` writes run receipts and cannot
    import ``_cli_flow`` (which imports it back) to reach the same guard — and a
    second copy of this check is how ``tine run --save`` came to be the one verb
    that silently destroyed the artifact already at its destination.
    """

    if output.is_dir():
        fail(f"{output} is a folder, not a regular file; give a file name")
    # is_symlink too: exists() follows a link, so a dangling one planted at the
    # destination read as a free slot and the write went wherever it pointed.
    if (output.exists() or output.is_symlink()) and not force:
        fail(f"Refusing to overwrite existing file: {output}. Pass --force.")


def refuse_conflict(args: argparse.Namespace, dests: Iterable[str], *, hint: str) -> None:
    """Exit 2 (usage) when two flags compete for one slot, so only one could be honoured.

    ``refuse_unhonoured`` names the mode that drops a flag; this names the pair
    where precedence alone decides the loser.  ``tine sign`` preferred --key-env
    over --key-file while ``tine verify`` preferred the opposite, so the same two
    flags meant different keys in the two halves of one workflow — silently.
    """
    flags = given(args, dests)
    if len(flags) < 2:
        return

    fail(f"{' and '.join(flags)} cannot be combined: only one takes effect. {hint}", USAGE)
