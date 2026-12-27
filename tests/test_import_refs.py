"""``tine import`` keeps each run under runs/<id> and never moves heads/main."""

from __future__ import annotations

import json

import pytest

from opentine import cli
from opentine._import_write import record
from opentine.graph import Run, StepKind
from opentine.repository import Repo
from opentine.repository._gc_prune import prune
from opentine.repository._live_runs import distinct_runs, live_runs
from opentine.trace import TraceEvent
from opentine.trace.recorder import Recorder


def _event(index: int, tag: str = "a") -> TraceEvent:
    return TraceEvent("model", float(index + 1), f"trace-{tag}", f"span-{index}",
                      parent_span_id=f"span-{index - 1}" if index else None, model="m",
                      inputs={"tag": tag, "n": index}, outputs={"output": index})  # fmt: skip


def _session(path, count: int, tag: str = "a"):
    rows = [json.dumps(_event(index, tag).to_dict()) for index in range(count)]
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return str(path)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    return Repo.init(tmp_path / "repo")


def _mine(repo) -> str:
    run = Run(id="mine", model_info="m")
    run.add_step(StepKind.model, {"text": "my work"}, {"text": "ok"})
    return repo.put_run(run, ref="heads/main").run_id


def _tine(capsys, *argv: str):
    capsys.readouterr()
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    out = capsys.readouterr()
    return code, out.out, out.err


def _import(capsys, repo, source, *extra):
    code, out, err = _tine(capsys, "import", source, "--format", "jsonl", "--repo",
                           str(repo.path), "--json", *extra)  # fmt: skip
    return code, json.loads(out) if out.strip() else err


def _runs(repo) -> dict[str, str]:
    return {name: oid for name, oid in repo.list_refs().items() if name.startswith("runs/")}


def test_an_import_does_not_move_heads_main(repo, tmp_path, capsys):
    mine = _mine(repo)
    code, body = _import(capsys, repo, _session(tmp_path / "a.jsonl", 2))
    assert code == 0 and repo.read_ref("heads/main") == mine
    ((name, oid),) = _runs(repo).items()
    assert name == "runs/" + oid.rpartition(":")[2]
    assert body["ref"] == name and body["refs"] == [name] and body["already_imported"] is False
    assert repo.load_run(name).steps
    code, out, _err = _tine(capsys, "import", _session(tmp_path / "b.jsonl", 2, "b"), "--format",
                            "jsonl", "--repo", str(repo.path))  # fmt: skip
    new = set(_runs(repo)) - {name}
    assert code == 0 and new.pop() in out.replace("\n", "")


def test_the_first_import_into_an_empty_repository_starts_heads_main(repo, tmp_path, capsys):
    _code, first = _import(capsys, repo, _session(tmp_path / "a.jsonl", 2))
    assert first["refs"] == [first["ref"], "heads/main"]
    _code, second = _import(capsys, repo, _session(tmp_path / "b.jsonl", 2, "b"))
    assert second["refs"] == [second["ref"]]
    assert repo.read_ref("heads/main") == repo.read_ref(first["ref"])


def test_an_explicit_ref_that_would_lose_a_run_needs_force(repo, tmp_path, capsys):
    mine = _mine(repo)
    source = _session(tmp_path / "a.jsonl", 2)
    code, err = _import(capsys, repo, source, "--ref", "heads/main")
    assert code != 0 and "--force" in str(err) and repo.read_ref("heads/main") == mine
    code, body = _import(capsys, repo, source, "--ref", "heads/main", "--force")
    assert code == 0 and body["refs"] == ["heads/main"]
    assert repo.read_ref("heads/main") != mine and _runs(repo) == {}
    # a session that only grew continues the run the ref holds
    code, body = _import(capsys, repo, _session(tmp_path / "a.jsonl", 3), "--ref", "heads/main")
    assert code == 0 and len(repo.load_run("heads/main").steps) == 3


def test_importing_the_same_session_again_keeps_its_run(repo, tmp_path, capsys):
    source = _session(tmp_path / "a.jsonl", 2)
    _code, first = _import(capsys, repo, source)
    _code, again = _import(capsys, repo, source)
    assert again["already_imported"] and again["ref"] == first["ref"] and again["refs"] == []
    # the same session named onto a branch is the same run, not a copy of it
    _code, named = _import(capsys, repo, source, "--ref", "heads/review")
    assert named["already_imported"] and named["refs"] == ["heads/review"]
    assert repo.read_ref("heads/review") == repo.read_ref(first["ref"])
    # a session that grew is a new run, and the earlier import stays
    _code, grown = _import(capsys, repo, _session(tmp_path / "a.jsonl", 3))
    assert not grown["already_imported"] and set(_runs(repo)) == {first["ref"], grown["ref"]}


def test_the_known_imports_index_is_only_a_cache(repo, tmp_path, capsys):
    source = _session(tmp_path / "a.jsonl", 2)
    _code, first = _import(capsys, repo, source)
    index = repo.path / "index" / "imports.json"
    for text in (None, "not json", json.dumps({first["ref"][5:]: "0" * 64})):
        index.unlink() if text is None else index.write_text(text, encoding="utf-8")
        _code, again = _import(capsys, repo, source)
        # a wrong entry costs a second copy at most; it never names another run
        assert again["already_imported"] or text is not None and "0000" in text
        assert repo.load_run(again["ref"]).steps


def test_importing_again_stores_nothing(repo, tmp_path, capsys):
    """The second build must not stay behind as an unreferenced run a corpus counts."""
    mine = _mine(repo)
    source = _session(tmp_path / "a.jsonl", 2)
    _code, first = _import(capsys, repo, source)
    before = set(repo.iter_oids())
    for _ in range(3):
        assert _import(capsys, repo, source)[1]["already_imported"]
    assert set(repo.iter_oids()) == before
    assert set(distinct_runs(repo)) == {mine, repo.read_ref(first["ref"])}


def test_a_session_held_by_any_ref_is_known(repo, tmp_path, capsys):
    """An experiment imported again is that run, not a new one that never was tried."""
    _mine(repo)
    source = _session(tmp_path / "a.jsonl", 2)
    _import(capsys, repo, source, "--ref", "experiments/try")
    _code, again = _import(capsys, repo, source)
    assert again["already_imported"]
    assert repo.read_ref(again["ref"]) == repo.read_ref("experiments/try")
    with pytest.raises(ValueError, match="promote.experimental-run"):
        repo.promote(repo.read_ref(again["ref"]), "prod")


def test_two_imports_of_one_file_at_once_store_one_run(repo, tmp_path, monkeypatch):
    """The second import starts when the first has looked and not yet published."""
    import threading

    from opentine import _import_write
    from opentine._import_target import ImportTarget

    _mine(repo)
    looked, second = threading.Event(), []
    real = _import_write.known_import

    def other():
        looked.wait(30)
        target = ImportTarget(None)
        record(Repo.open(repo.path), [_event(0)], target, None)
        second.append(target.reused)

    thread = threading.Thread(target=other)

    def slow(*args):
        found = real(*args)
        if threading.current_thread() is not thread:
            looked.set()
            thread.join(0.5)  # without the lock it finishes here, with a run of its own
        return found

    monkeypatch.setattr(_import_write, "known_import", slow)
    thread.start()
    record(repo, [_event(0)], None, None)
    thread.join(60)
    assert second == [True] and len(_runs(repo)) == 1


def test_an_import_lock_left_behind_does_not_stop_an_import(repo):
    from opentine._import_known import importing

    with importing(repo), importing(repo, wait=0.0):
        assert (repo.path / "index" / "imports.lock").exists()
    assert not (repo.path / "index" / "imports.lock").exists()


@pytest.mark.parametrize("damage", ["missing", "corrupt"])
def test_importing_again_restores_a_lost_run(repo, tmp_path, capsys, monkeypatch, damage):
    monkeypatch.setenv("OPENTINE_RUN_PACK", "0")  # one file per object
    _mine(repo)
    source = _session(tmp_path / "a.jsonl", 2)
    _code, first = _import(capsys, repo, source)
    digest = first["ref"].rpartition("/")[2]
    (path,) = [p for p in (repo.path / "objects").rglob("*") if p.is_file()
               and p.as_posix().replace("/", "").endswith(digest)]  # fmt: skip
    path.chmod(0o600)
    path.unlink() if damage == "missing" else path.write_bytes(b"garbage")
    code, again = _import(capsys, repo, source)
    assert code == 0 and not again["already_imported"] and again["ref"] != first["ref"]
    assert repo.load_run(again["ref"]).steps


def test_a_runs_ref_names_the_run_it_holds(repo):
    mine = _mine(repo)
    for name in ("runs/review", "runs/" + "0" * 64):
        with pytest.raises(ValueError, match="runs/"):
            repo.update_ref(name, mine)
    repo.update_ref("runs/" + mine.rpartition(":")[2], mine)
    assert repo.fsck().ok
    path = repo.path / "refs" / "runs" / ("0" * 64)
    path.write_text(mine + "\n", encoding="ascii")
    assert not repo.fsck().ok


def test_a_runs_ref_is_a_root_and_is_listed(repo, tmp_path, capsys):
    _mine(repo)
    _code, body = _import(capsys, repo, _session(tmp_path / "a.jsonl", 2, "zebra"))
    name = body["ref"]
    prune(repo, min_age=0, delete=True)
    assert repo.load_run(name).steps
    at = ("--repo", str(repo.path))
    assert name in _tine(capsys, "log", "--all", "--oneline", *at)[1].replace("\n", "")
    assert _tine(capsys, "log", name, *at)[0] == 0
    code, out, _err = _tine(capsys, "query", "SELECT COUNT(*) AS n FROM runs", "--json", *at)
    assert code == 0 and json.loads(out)["rows"][0] in ([2], {"n": 2})
    found = _tine(capsys, "repo", "search", "zebra", "--json", *at)[1]
    assert repo.read_ref(name) in found
    assert name in json.loads(_tine(capsys, "repo", "branch", "-a", "--json", *at)[1])["branches"]
    assert _tine(capsys, "repo", "branch", "-d", name, *at)[0] == 0 and _runs(repo) == {}


def test_redact_check_reads_imported_runs(repo, tmp_path, capsys):
    _mine(repo)
    _import(capsys, repo, _session(tmp_path / "a.jsonl", 2))
    from opentine.commands.redact import _runs as checked

    imported = set(_runs(repo).values())
    assert imported and imported < set(checked(repo, None))


def test_resuming_an_imported_run_does_not_move_its_ref(repo):
    run_id = record(repo, [_event(0)], None, None)
    name = "runs/" + run_id.rpartition(":")[2]
    repo.update_ref("heads/live", run_id)
    Recorder.resume(repo, name, ref="heads/live").append(_event(1))
    assert repo.read_ref(name) == run_id
    grown = Recorder.resume(repo, name)
    assert grown.ref == "heads/main"
    grown.append(_event(1))
    assert repo.read_ref(name) == run_id and repo.read_ref("heads/main") == grown.run_id
    # heads/main holds other work now: the caller names the ref that continues the import
    with pytest.raises(ValueError, match="heads/NAME"):
        Recorder.resume(repo, name)
    assert Recorder.resume(repo, name, ref="heads/live").ref == "heads/live"


def test_an_imported_run_that_was_continued_counts_once(repo):
    run_id = record(repo, [_event(0)], None, None)  # starts heads/main as well
    recorder = Recorder.resume(repo, run_id, ref="heads/main")
    recorder.append(_event(1))
    assert repo.read_ref("runs/" + run_id.rpartition(":")[2]) == run_id
    assert live_runs(repo) == [recorder.run_id] and distinct_runs(repo) == [recorder.run_id]


def test_a_push_of_every_branch_leaves_imported_runs_out(repo, tmp_path, capsys):
    _mine(repo)
    _code, body = _import(capsys, repo, _session(tmp_path / "a.jsonl", 2))
    at = ("push", "https://tine.example/r", "--dry-run", "--repo", str(repo.path))
    sent = {}
    for flags in (("--all",), ("--runs",), ("--all", "--runs")):
        preview = json.loads(_tine(capsys, *at, *flags)[1])
        sent[flags] = [row["ref"] for row in preview["refs"]]
    assert sent[("--all",)] == ["heads/main"] and sent[("--runs",)] == [body["ref"]]
    assert sent[("--all", "--runs")] == ["heads/main", body["ref"]]


def test_a_bundle_carries_an_imported_run_under_its_own_name(repo, tmp_path):
    from opentine import _bundle

    run_id = record(repo, [_event(0)], None, None)
    name = "runs/" + run_id.rpartition(":")[2]
    target = Repo.init(tmp_path / "other")
    _bundle.unbundle(target, _bundle.create(repo, [name]), "up")
    assert target.read_ref(f"remotes/up/{name}") == run_id


def test_a_fleet_root_and_a_v4_file_get_their_own_refs(repo, tmp_path, capsys):
    from opentine._artifact_v4_repo import export_v4
    from opentine._import_fleet import record_fleet

    mine = _mine(repo)
    root = record_fleet(repo, [_event(0, "f")], None, None, "")["root"]
    assert _runs(repo) == {"runs/" + root.rpartition(":")[2]: root}
    other = Repo.init(tmp_path / "other")
    oid = record(other, [_event(0, "v")], None, None)
    (tmp_path / "v.tine").write_bytes(export_v4(other, oid))
    argv = ("import", str(tmp_path / "v.tine"), "--repo", str(repo.path), "--json")
    code, out, _err = _tine(capsys, *argv)
    own = "runs/" + oid.rpartition(":")[2]
    assert code == 0 and json.loads(out)["refs"] == [own] and repo.read_ref(own) == oid
    code, out, err = _tine(capsys, *argv, "--ref", "heads/main")
    assert code != 0 and "--force" in out + err and repo.read_ref("heads/main") == mine


def test_an_mcp_proxy_session_is_installed_under_its_own_ref(repo, tmp_path):
    from opentine.commands.mcp_proxy import _install

    mine = _mine(repo)
    run = Run(id="session")
    run.add_step(StepKind.tool, {"name": "t"}, {"ok": True})
    run.save(tmp_path / "s.tine")
    _install(tmp_path / "s.tine", str(repo.path), None)
    assert repo.read_ref("heads/main") == mine and len(_runs(repo)) == 1
    _install(tmp_path / "s.tine", str(repo.path), "heads/main")  # a named ref moves, as before
    assert repo.read_ref("heads/main") in _runs(repo).values()


def test_a_remote_holds_a_runs_ref_only_under_its_own_name(repo, tmp_path, monkeypatch):
    from opentine.repository import client
    from tests.test_tombstones import _remote

    run_id = record(repo, [_event(0)], None, None)
    name = "runs/" + run_id.rpartition(":")[2]
    service, _http = _remote(tmp_path, monkeypatch)
    at = {"tenant": "acme", "token": "t"}
    with pytest.raises(Exception, match="400|409|422|runs/"):
        client.push(repo, "https://remote", ref=name, remote_ref="runs/" + "0" * 64, **at)
    client.push(repo, "https://remote", ref=name, **at)
    other = Repo.init(tmp_path / "other")
    client.fetch(other, "https://remote", ref=name, **at)
    assert other.read_ref(f"remotes/origin/{name}") == run_id


def test_following_an_imported_run_names_its_own_ref():
    from opentine.commands.log_follow import ref_name

    assert ref_name("runs/" + "0" * 64) == "runs/" + "0" * 64
