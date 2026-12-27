"""Group spellings (``tine repo storage gc``) resolve exactly like the old verbs."""

from __future__ import annotations

import pytest

from opentine import cli
from opentine.commands import groups as _cli_groups
from opentine.commands import registry as _cli_registry
from opentine.commands import removed as _removed
from opentine.commands.removed import match

from .cli_group_pairs import PAIRS
from .test_cli_alias_compat import plain, v3  # noqa: F401  (fixtures)

# Recorded per invocation, not part of what the handler is asked to do.
_VOLATILE = {"tine_argv"}


def _resolved(argv):
    parser, args = cli.parse(list(argv))
    handler, args, via_repo = cli.resolve(parser, args)
    fields = {k: v for k, v in vars(args).items() if k not in _VOLATILE}
    return handler, via_repo, fields


@pytest.mark.parametrize("pair", PAIRS, ids=[" ".join(p[2]) for p in PAIRS])
def test_group_spelling_matches_old_spelling(pair, request, monkeypatch, capsys) -> None:
    """The group spelling is parsed by the old verb's parser, to the same Namespace.

    When the old spelling was removed in 0.99.16 it is refused as typed (exit 2);
    its parser is still the internal target, compared with the check bypassed.
    A removed group word is only refused.
    """
    where, old, new = pair
    request.getfixturevalue(where)
    if match(new):  # a group word removed in 0.99.16 (`share create`, `trust keygen`)
        with pytest.raises(SystemExit) as refused:
            cli.parse(list(new))
        assert refused.value.code == 2 and "was removed" in capsys.readouterr().err
        return
    want = _resolved(new)
    if match(old):
        with pytest.raises(SystemExit) as refused:
            cli.parse(list(old))
        assert refused.value.code == 2 and "was removed" in capsys.readouterr().err
        monkeypatch.setattr(_removed, "reject", lambda argv: None)
    assert want == _resolved(old)


def test_every_group_word_has_a_pair() -> None:
    for group, (_, words) in _cli_registry.GROUPS.items():
        mine = [new for _, _, new in PAIRS if new[0] == group]
        spelled = {tuple(new[1:3]) for new in mine} | {(new[1],) for new in mine}
        for key in words:
            assert key in spelled, (group, key)


def test_agent_group_keeps_its_own_subcommands(plain) -> None:  # noqa: F811
    for word in ("id", "show", "trust", "keys"):
        assert _cli_groups.rewrite(["agent", word, "x"]) == ["agent", word, "x"]
    words = {key[0] for key in _cli_registry.GROUPS["agent"][1]}
    assert words.isdisjoint({"id", "show", "trust", "keys"})
    _, args = cli.parse(["agent", "who", "--json"])
    assert args.command == "who" and args.json


def test_verify_routes_a_bundle_file_only(plain) -> None:  # noqa: F811
    from opentine._bundle import MAGIC

    (plain / "b.tbundle").write_bytes(MAGIC + b"x" * 40)
    (plain / "r.tine").write_bytes(b"{}")
    assert _resolved(["verify", "b.tbundle"]) == _resolved(["bundle", "verify", "b.tbundle"])
    assert _cli_groups.rewrite(["verify", "r.tine"]) == ["verify", "r.tine"]
    assert _cli_groups.rewrite(["verify", "missing"]) == ["verify", "missing"]
    flagged = ["verify", "b.tbundle", "--require-signature"]
    assert _cli_groups.rewrite(flagged) == flagged


def test_original_argv_is_recorded(plain) -> None:  # noqa: F811
    _, args = cli.parse(["repo", "storage", "gc", "--json"])
    assert args.tine_argv == ["repo", "storage", "gc", "--json"]
    assert args.command == "gc" and args.json


def test_passthrough_tail_is_never_rewritten() -> None:
    argv = ["repo", "migrate", "r1", "--", "--to-v3"]
    assert _cli_groups.rewrite(argv) == ["migrate", "r1", "--", "--to-v3"]
    assert _cli_groups.rewrite(["repo", "migrate", "--to-v3", "x"]) == ["migrate-v3", "x"]
    assert _cli_groups.rewrite(["gc"]) == ["gc"]


def test_builtin_group_beats_a_trusted_alias_and_warns(v3, capsys) -> None:  # noqa: F811
    cli.main(["config", "alias.repo", "log"])
    capsys.readouterr()
    _, args = cli.parse(["repo", "storage", "du"])
    assert args.command == "du"
    assert "alias.repo is shadowed" in capsys.readouterr().err


def test_a_plain_alias_is_not_refused(plain, capsys) -> None:  # noqa: F811
    """``tine gc`` is a live alias of ``tine repo storage gc``: it parses, silently."""
    assert cli.parse(["gc", "--json"])[1].command == "gc"
    assert cli.parse(["repo", "storage", "gc"])[1].command == "gc"
    assert capsys.readouterr().err == ""


def test_help_lists_group_subcommands(capsys) -> None:
    with pytest.raises(SystemExit):
        cli.main(["repo", "--help"])
    out = capsys.readouterr().out
    for word in ("init", "storage", "integrate", "migrate"):
        assert word in out
    cli.main(["help", "repo"])
    assert "storage" in capsys.readouterr().out


def test_plumbing_is_hidden_from_repo_help_but_listed_by_help_all(capsys) -> None:
    """CLI layout batch 5: ``repo-*`` verbs are hidden ``tine repo`` members."""
    from opentine.commands.registry import PLUMBING

    with pytest.raises(SystemExit):
        cli.parse(["repo", "--help"])
    listing = capsys.readouterr().out
    assert all(f"repo-{v}" not in listing for v in PLUMBING)
    assert "\n    show " not in listing
    assert cli.main(["help", "--all"]) in (0, None)
    every = capsys.readouterr().out
    for verb in PLUMBING:
        assert f"    repo {verb} " in every
    assert every.index("Porcelain:") < every.index("Groups") < every.index("Plumbing")
