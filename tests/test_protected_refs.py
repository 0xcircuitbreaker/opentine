"""RSI-1: promotions/* and tags/* are written only by promote and tag."""

from __future__ import annotations

from pathlib import Path

import pytest

from opentine import Run, StepKind, cli
from opentine.commands.git_rewrite import _place
from opentine.repository import Repo
from opentine.repository._merge_ops import merge_runs, pick_events
from opentine.repository._reflog import read_reflog
from opentine.trace.recorder import Recorder

PROTECTED = ("promotions/prod", "tags/v1")


def _run(store: Repo, tag: str, ref: str) -> str:
    run = Run(id=f"run{tag}", model_info="m")
    run.add_step(StepKind.model, {"text": tag}, {"text": "ok"})
    return store.put_run(run, ref=ref).run_id


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(cli, "RUNS_DIR", Path(".tine_runs"))
    store = Repo.init(tmp_path)
    first = _run(store, "a", "heads/main")
    store.promote(first, "prod")
    cli.main(["tag", "v1", first])
    _run(store, "b", "heads/main")
    return store


def _cli_reset(store: Repo, ref: str) -> None:
    try:
        cli.main(["reset", ref, "heads/main"])
    except SystemExit as exc:
        raise ValueError("refused") from exc


def _rebase_place(store: Repo, ref: str) -> None:
    _place(store, ref, "rebase", store.read_ref("heads/main"), force=True)


def _put_run(store: Repo, ref: str) -> None:
    _run(store, "c", ref)


def _fork(store: Repo, ref: str) -> None:
    head = store.read_ref("heads/main")
    store.fork(head, store.get(head).payload()["events"][0], ref=ref)


def _recorder(store: Repo, ref: str) -> None:
    Recorder.start(store, ref=ref, capture=False)


def _merge(store: Repo, ref: str) -> None:
    merge_runs(store, "heads/main", "heads/main", ref=ref)


def _pick(store: Repo, ref: str) -> None:
    head = store.read_ref("heads/main")
    pick_events(store, "heads/main", store.get(head).payload()["events"][:1], ref=ref)


def _migrate(store: Repo, ref: str) -> None:
    store.migrate_v2("missing.tine", ref=ref)


def _install_v4(store: Repo, ref: str) -> None:
    from opentine._artifact_v4_repo import install_v4

    install_v4(store, {}, ref=ref)


WRITERS = [
    _cli_reset,
    _rebase_place,
    _put_run,
    _fork,
    _recorder,
    _merge,
    _pick,
    _migrate,
    _install_v4,
]


@pytest.mark.parametrize("ref", PROTECTED)
@pytest.mark.parametrize("writer", WRITERS, ids=lambda w: w.__name__.strip("_"))
def test_every_writer_but_promote_and_tag_refuses_a_protected_ref(repo, writer, ref, capsys):
    before = repo.read_ref(ref)
    log = read_reflog(repo.path, ref)
    with pytest.raises(ValueError) as exc:
        writer(repo, ref)
    if writer is not _cli_reset:
        assert str(exc.value).startswith("promote.protected-ref: ")
    else:
        captured = capsys.readouterr()
        assert "promote.protected-ref" in captured.err + captured.out
    assert repo.read_ref(ref) == before
    assert read_reflog(repo.path, ref) == log


@pytest.mark.parametrize("ref", ["promotions/new", "tags/new"])
def test_a_new_protected_ref_is_not_created_by_reset(repo, ref):
    with pytest.raises(SystemExit):
        cli.main(["reset", ref, "heads/main"])
    assert repo.read_ref(ref) is None
    assert read_reflog(repo.path, ref) == []


def test_promote_and_tag_still_write_their_namespaces(repo):
    head = repo.read_ref("heads/main")
    repo.promote(head, "prod", expected_old=repo.read_ref("promotions/prod"))
    cli.main(["tag", "v2", head])
    assert repo.read_ref("promotions/prod") == head
    assert repo.read_ref("tags/v2") == head
