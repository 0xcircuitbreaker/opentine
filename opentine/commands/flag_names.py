"""One flag name per meaning: ``--key-file`` for a private key, ``-o/--output`` for a path.

Commands grew ``--key``, ``--sign-key``, ``--ed25519-key-file``, ``--sign``, ``--out``
and ``--dest`` for the same two things. ``canonicalise_flags`` walks the finished
parser and gives every such flag its canonical name; the old spelling stays in the
parser's lookup table, so it still parses (to the same action, ``required`` and
mutually exclusive groups included) but help, usage and errors no longer show it.
The Namespace ``dest`` does not change. Old spellings are not removed or warned
about (``--sign-key`` keeps the notice it has had since 0.85).

A command that declares ``add_argument("--key", ...)`` therefore gets
``--key-file`` without doing anything. A flag that looks the same but means
something else is listed, with the reason, in ``KEPT`` (one command) or
``KEPT_EVERYWHERE``; tests/test_cli_flag_names.py fails on any other.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator

KEY_FILE, OUTPUT, OUTPUT_SHORT = "--key-file", "--output", "-o"

#: Old spelling -> canonical name, on every command.
RENAMED: dict[str, str] = {
    "--key": KEY_FILE,
    "--sign-key": KEY_FILE,
    "--ed25519-key-file": KEY_FILE,
    "--out": OUTPUT,
    "--dest": OUTPUT,
}
#: Old spellings that mean a key file only on these commands (canonical words).
RENAMED_ON: dict[str, dict[str, str]] = {
    "export evidence": {"--sign": KEY_FILE},
    "safety audit-kit build": {"--sign": KEY_FILE},
}

_HMAC = "--key-file is the HMAC key file on this command; this is its Ed25519 counterpart"
#: ``"command --flag"`` -> why it keeps its name although the flag is in ``RENAMED``.
KEPT: dict[str, str] = {
    **{
        f"{command} --ed25519-key-file": _HMAC
        for command in (
            "agent actions", "eval score", "push", "redact check",
            "repo storage purge", "repo tag", "share bundle create", "share publish hf", "sign",
            "trust attest",
        )
    },
    "verify --sign-key": "--key-file is the HMAC key that checks the run; this signs the report",
    "trust scitt verify --key": "the issuer's public key, not a private key",
    "dataset curate --out": "a dataset name in the repository, not a path",
    "cost --otlp": "a second output: metrics, beside --statement",
    "cost --statement": "a second output: the signed statement, beside --otlp",
    "doctor --bundle": "asks for another document, the support bundle, and names it",
    "eval compare --attest": "signs the result only when given; --key-file elsewhere is the "
    "key of a record the command always writes",
    "eval label assign --reviewer": "a person's public key",
    "eval label next --reviewer": "a person's public key",
    "eval label reassign --from": "a person's public key",
    "eval label reassign --to": "a person's public key",
    "export --compress": "how --output is compressed, not where it goes",
    "fleet --member": "the member's name, not a key file",
    "hub verdicts --write": "asks for another document, the canonical index, and names it",
    "key generate --pub": "a second output: the public half, beside --output",
    "verify --report": "a second output: the verify report, beside the printed verdict",
    "push --manifest": "a second output: the manifest, beside the push",
}  # fmt: skip

#: Key and output flags with a meaning of their own, wherever they appear.
KEPT_EVERYWHERE: dict[str, str] = {
    "--save": "where a run is stored as a .tine artifact, beside any --output document",
    "--stop-key": "a second key: the runner's, for the stop-compliance record",
    "--budget-key": "a second key: signs budget records, not the run",
    "--monitor-key": "a second key: signs monitor verdicts",
    "--attest-key": "a second key: signs --attest, beside the record's own key",
    "--requester-key": "identifies the requester; nothing is signed with it",
    "--c2pa-key": "a second key: the C2PA certificate's PEM key",
    "--seal-key": "a symmetric sealing key, beside the signing key",
    "--vsa-signing-key": "a second key: the server's, beside its TLS key",
    "--app-key-file": "a GitHub App key: authenticates to the forge, signs no record",
    "--optimizer-key": "a key to lint, not to sign with",
    "--candidate-out": "a second output: the candidate's view",
    "--secret-out": "a second output: the seed secret",
    "--seed-out": "a second output: the seed",
    "--export": "a second output: the export a result was computed from",
    "--log-dir": "a folder that gets one file per member",
    "--vsa-dir": "a folder that gets one file per push",
    "--pubkey": "a public key",
    "--log-key": "a public key",
    "--rekor-key": "a public key",
    "--ct-key": "a public key",
    "--service-key": "a public key",
    "--owner-key": "a public key",
    "--reviewer-key": "a public key",
    "--public-key": "a public key",
    "--cluster-key": "the name of a data field",
}

_METAVARS = {KEY_FILE: "KEY", OUTPUT: "PATH"}


def command(parser: argparse.ArgumentParser) -> str:
    """The canonical words of *parser* without ``tine`` (``trust witness cosign``)."""
    return " ".join(parser.prog.split()[1:])


def hide(parser: argparse.ArgumentParser, action: argparse.Action, *old: str) -> None:
    """Keep each *old* spelling of *action* parsing, but out of help and usage."""
    action.option_strings = [name for name in action.option_strings if name not in old]
    hidden = [*getattr(action, "hidden_names", ()), *old]
    action.hidden_names = hidden  # type: ignore[attr-defined]
    for name in old:
        parser._option_string_actions[name] = action


def _canonical(
    parser: argparse.ArgumentParser, where: str, action: argparse.Action, renamed: dict[str, str]
) -> None:
    old = [n for n in action.option_strings if n in renamed and f"{where} {n}" not in KEPT]
    for name in dict.fromkeys(renamed[n] for n in old):
        parser._option_string_actions.setdefault(name, action)
        if parser._option_string_actions[name] is not action:
            raise ValueError(f"tine {where}: {old} and {name} name two flags; see KEPT")
        if name not in action.option_strings:
            action.option_strings = [*action.option_strings, name]
        if action.metavar is None and action.nargs != 0:
            action.metavar = _METAVARS[name]
    if old:
        hide(parser, action, *old)
    if OUTPUT in action.option_strings and OUTPUT_SHORT not in parser._option_string_actions:
        parser._option_string_actions[OUTPUT_SHORT] = action
        action.option_strings = [OUTPUT_SHORT, *action.option_strings]


def walk(parser: argparse.ArgumentParser) -> Iterator[argparse.ArgumentParser]:
    """Every distinct parser under *parser*, itself included."""
    seen: set[int] = set()
    todo = [parser]
    while todo:
        node = todo.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        yield node
        for action in node._actions:
            if isinstance(action, argparse._SubParsersAction):
                todo.extend(action.choices.values())


def canonicalise_flags(root: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Give every key and output flag under *root* its one name."""
    for parser in walk(root):
        where = command(parser)
        renamed = {**RENAMED, **RENAMED_ON[where]} if where in RENAMED_ON else RENAMED
        names = {OUTPUT, *renamed}
        for action in parser._actions:
            if not names.isdisjoint(action.option_strings):
                _canonical(parser, where, action, renamed)
    return root


__all__ = ["KEPT", "KEPT_EVERYWHERE", "RENAMED", "RENAMED_ON", "canonicalise_flags", "command",
           "hide", "walk"]  # fmt: skip
