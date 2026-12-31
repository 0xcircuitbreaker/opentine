"""An empty ``--pubkey``, ``--pin`` or ``--policy`` is an error, never "no key pinned"."""

from __future__ import annotations

import json

import pytest

from opentine import Run, StepKind, cli
from opentine.commands.empty_options import _TRUST, _empty
from tests._cli_paths import leaves
from tests.hostile.arguments import base_argv, takes_value

IDS = dict.fromkeys(("run", "event", "pub", "edkey"), "x")
LEAVES = leaves()
#: By this rule, or by argparse before it.
REFUSED = ("is empty", "not allowed with argument", "invalid int value", "are required")


def _options(leaf: str):
    options = [a for a in LEAVES[leaf]._actions if a.option_strings and takes_value(a)]
    return [a for a in options if _TRUST.search(a.dest) and not a.choices]


@pytest.mark.parametrize("leaf", [name for name in LEAVES if _options(name)])
def test_no_command_takes_an_empty_trust_option(leaf, capsys):
    argv, slots = base_argv(leaf, LEAVES[leaf], IDS)
    if leaf.startswith("tine serve "):  # its own options come before the action
        pytest.skip("covered by the options of tine serve")
    for option in _options(leaf):
        assert not _empty(option.default), "an empty default would always be refused"
        given = [i for i, action in slots if action is option]
        given += [i for i, word in enumerate(argv, 1) if word in option.option_strings]
        verb = len(leaf.split()) - 1  # right after it: a wrapped command takes what follows it
        words = [*argv[: given[0]], "", *argv[given[0] + 1 :]] if given else [
            *argv[:verb], option.option_strings[-1], "", *argv[verb:]]  # fmt: skip
        with pytest.raises(SystemExit) as stop:
            cli.parse(words)
        said = capsys.readouterr().err
        assert stop.value.code == 2 and any(why in said for why in REFUSED), (option.dest, said)


def test_the_options_that_pin_a_verification_are_covered():
    dests = {a.dest for a in _options("tine verify")}
    assert {"pubkey", "pin", "trust_policy", "log_vkey", "witness_vkey", "rekor_key", "ct_key",
            "fulcio_root", "trusted_root", "tsa_roots", "cert_identity", "cert_oidc_issuer",
            "model_pubkey", "witness_files"} <= dests  # fmt: skip


@pytest.mark.parametrize("option", ["--pubkey", "--pin", "--policy"])
def test_verify_with_an_empty_pin_does_not_pass(option, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    run = Run(id="aaaa0001", model_info="m")
    run.add_step(StepKind.model, {"text": "q"}, {"text": "a"})
    run.save(tmp_path / "run.tine")
    for argv in (["verify", "run.tine", option, ""], ["verify", "run.tine", f"{option}="]):
        with pytest.raises(SystemExit) as stop:
            cli.main([*argv, "--json"])
        assert stop.value.code == 2
        message = json.loads(capsys.readouterr().out)["error"]["message"]
        assert f"{option} is empty" in message
