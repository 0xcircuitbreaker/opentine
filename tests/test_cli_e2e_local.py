"""Commands on a local repository, end to end, as text and with ``--json``."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from opentine import Run, StepKind, cli
from opentine import schemas as _schemas
from opentine.repository import Repo
from opentine.signing import generate_ed25519

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def tine(capsys, *argv: str, code: int | None = 0) -> str:
    """Standard output of one command that ends with *code* (None: any failure)."""
    capsys.readouterr()
    got = 0
    try:
        cli.main([str(a) for a in argv])
    except SystemExit as exc:
        got = exc.code or 0
    captured = capsys.readouterr()
    assert got == code or (code is None and got), captured.out + captured.err
    return captured.out


def tine_json(capsys, *argv: str, code: int | None = 0) -> dict:
    document = json.loads(tine(capsys, *argv, "--json", code=code))
    if "command" in document or "error" in document:
        assert _schemas.validate_output(document) == [], document
    return document


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A repository in the working directory whose run was extended three times."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    store = Repo.init(tmp_path)
    run = Run(id="base0001", model_info="m", user_prompt="p")
    for index in range(4):
        run.add_step(StepKind.model, {"text": f"q{index}"}, {"text": f"a{index}"})
        store.put_run(run, ref=f"heads/r{index}")
    seed, public = generate_ed25519()
    Path("k.key").write_text(seed + "\n")
    Path("k.key").chmod(0o600)
    Path("k.pub").write_text(public + "\n")
    return store


def _git(*argv: str) -> None:
    subprocess.run(["git", *argv], check=True, capture_output=True)


def _runs(repo) -> list[str]:
    return [repo.read_ref(f"heads/r{i}") for i in range(4)]


def test_a_bisect_by_hand_from_start_to_reset(repo, capsys):
    runs = _runs(repo)
    where = ("--repo", ".")
    first = tine_json(capsys, "bisect", "start", runs[3], runs[0], "--runs", *runs, *where)
    assert first["next"] == runs[1]
    rows = tine_json(capsys, "bisect", "log", *where)["log"]
    assert [(r["verdict"], r["item"]) for r in rows] == [("bad", runs[3]), ("good", runs[0])]
    after = tine_json(capsys, "bisect", "good", *where)
    assert after["next"] == runs[2]
    skipped = tine_json(capsys, "bisect", "skip", *where)
    assert skipped["next"] is None
    assert f"First bad run: {runs[3]}" in tine(capsys, "bisect", "log", *where)
    assert tine_json(capsys, "bisect", "reset", *where)["cleared"] is True
    assert "no bisect in progress" in tine_json(
        capsys, "bisect", "log", *where, code=2)["error"]["message"]  # fmt: skip


@pytest.mark.parametrize("verdict", ["good", "skip"])
def test_a_bisect_verdict_as_text_names_the_next_run(repo, capsys, verdict):
    runs = _runs(repo)
    tine(capsys, "bisect", "start", runs[3], runs[0], "--runs", *runs, "--repo", ".")
    assert runs[2][:12] in tine(capsys, "bisect", verdict, runs[1], "--repo", ".")


def test_unbundle_brings_every_ref_into_its_namespace(repo, capsys, tmp_path):
    tine(capsys, "share", "bundle", "create", "b.bundle", "heads/r3")
    target = Repo.init(tmp_path / "other")
    where = ("--repo", tmp_path / "other")
    out = tine_json(capsys, "share", "bundle", "unbundle", "b.bundle", "--as", "friend", *where)
    assert out["updated"] == {"remotes/friend/r3": repo.read_ref("heads/r3")}
    assert target.read_ref("remotes/friend/r3") == repo.read_ref("heads/r3")
    assert "friend" in tine(capsys, "share", "bundle", "unbundle", "b.bundle", "--as", "friend",
                            *where)  # fmt: skip


@needs_git
def test_a_bundle_travels_through_a_git_remote(repo, capsys, tmp_path):
    _git("init", "-q", "--bare", "remote.git")
    remote = (tmp_path / "remote.git").as_posix()
    for number in (1, 2):
        ref = f"heads/r{number}"
        pushed = tine_json(capsys, "share", "bundle", "push", remote, ref, "--repo", ".")
        assert pushed["commit"]
    Repo.init(tmp_path / "other")
    where = ("--as", "friend", "--repo", tmp_path / "other")
    out = tine_json(capsys, "share", "bundle", "fetch", remote, *where)
    assert out["updated"]["remotes/friend/r2"] == repo.read_ref("heads/r2")


@needs_git
def test_the_trailers_hook_names_the_run_that_wrote_a_staged_file(repo, capsys):
    _git("init", "-q", ".")
    run = Run(id="wrote0001", model_info="m")
    path = str(Path("a.py").resolve())
    call = {"name": "Write", "arguments": {"file_path": path, "content": "x = 1\n"}}
    run.add_step(StepKind.tool, call, {"result": "ok"})
    run.save(Path("runs") / "wrote0001.tine")
    Path("a.py").write_text("x = 1\n")
    _git("config", "tine.runsDir", str(Path("runs").resolve()))
    _git("add", "a.py")
    Path("MSG").write_text("subject\n")
    out = tine_json(capsys, "git", "trailers", "MSG")
    assert out["runs"] == ["wrote0001"]
    assert Path("MSG").read_text() == "subject\n\nTine-Run: wrote0001\n"


def test_repack_keeps_every_object(repo, capsys):
    before = {oid: repo.raw(oid) for oid in repo.iter_oids()}
    tine_json(capsys, "repo", "storage", "repack")
    tine(capsys, "repo", "storage", "repack")
    store = Repo.open(".")
    assert not list((store.path / "objects").rglob("*/*/*"))
    assert {oid: store.raw(oid) for oid in store.iter_oids()} == before


def test_fsck_and_object_answer_in_json(repo, capsys):
    assert tine_json(capsys, "repo", "storage", "fsck")["ok"] is True
    oid = repo.read_ref("heads/r3")
    assert tine_json(capsys, "repo", "object", oid)["id"] == oid


def test_worktree_prune_forgets_only_what_is_gone(repo, capsys, tmp_path):
    for name in ("kept", "gone"):
        tine(capsys, "repo", "worktree", "add", tmp_path / name, "heads/r3")
    shutil.rmtree(tmp_path / "gone")
    out = tine_json(capsys, "repo", "worktree", "prune")
    assert out["result"] == ["gone"]
    rows = tine_json(capsys, "repo", "worktree", "list")["result"]
    assert [row["name"] for row in rows] == ["kept"]
    tine(capsys, "repo", "worktree", "prune")


def test_a_merge_queue_lease_is_extended_only_by_its_holder(repo, capsys):
    tine(capsys, "merge-queue", "init", "q", "--target", "heads/r0")
    queued = tine_json(capsys, "merge-queue", "add", "q", "heads/r1")["queue"]["entries"]
    assert [entry["run"] for entry in queued] == [repo.read_ref("heads/r1")]
    lease = tine_json(capsys, "merge-queue", "claim", "q", "--holder", "a")["queue"]
    beat = ("merge-queue", "heartbeat", "q", "--fencing", lease["fencing"])
    longer = tine_json(capsys, *beat, "--holder", "a", "--ttl", "600")["queue"]
    assert longer["fencing"] == lease["fencing"]
    assert longer["lease_expires_ms"] > lease["lease_expires_ms"]
    tine(capsys, *beat, "--holder", "a", "--ttl", "600")
    refused = tine_json(capsys, *beat, "--holder", "b", code=1)
    assert refused["error"]["message"]


def test_a_dataset_survives_import_and_export(repo, capsys):
    rows = [{"id": f"c{i}", "input": f"q{i}", "expected": "4"} for i in range(3)]
    Path("in.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    assert tine_json(capsys, "dataset", "import", "in.jsonl", "--output", "a.jsonl")["items"] == 3
    assert tine_json(capsys, "dataset", "export", "a.jsonl", "--output", "b.jsonl")["items"] == 3
    read = [json.loads(line) for line in Path("b.jsonl").read_text().splitlines()]
    assert [r["id"] for r in read] == ["c0", "c1", "c2"]
    assert "3" in tine(capsys, "dataset", "import", "in.jsonl", "--output", "c.jsonl")


def test_the_custody_log_lists_a_signed_event(repo, capsys):
    Path("weights").write_bytes(b"w")
    record = ("trust", "custody", "record", "exported", "weights", "--key-file", "k.key")
    tine(capsys, *record)
    out = tine_json(capsys, "trust", "custody", "log")
    assert [(r["action"], r["subject"]) for r in out["records"]] == [("exported", "weights")]


def test_a_review_exported_from_one_repository_imports_into_another(repo, capsys, tmp_path):
    tine(capsys, "review", "create", "r1", "--title", "First", "--key-file", "k.key")
    tine(capsys, "review", "export", "r1", "--output", "r1.json")
    Repo.init(tmp_path / "other")
    where = ("--repo", tmp_path / "other")
    out = tine_json(capsys, "review", "import", "r1.json", *where)
    assert out["added"] == {"decisions": 0, "versions": 1}
    assert "imported 0 version(s)" in tine(capsys, "review", "import", "r1.json", *where)
    assert "review r1 v0" in tine(capsys, "review", "show", "r1", *where)


@needs_git
@pytest.mark.parametrize("command", [("install-hook",), ("trailers", "MSG")])
def test_the_git_commands_need_a_git_repository(repo, capsys, command):
    Path("MSG").write_text("subject\n")
    tine(capsys, "git", *command, code=2)
    said = tine_json(capsys, "git", *command, code=2)["error"]["message"]
    assert "git" in said and Path("MSG").read_text() == "subject\n"


def test_a_bisect_reset_and_a_token_name_what_they_cannot_open(repo, capsys):
    where = ("--repo", "no-such-thing")
    assert "no-such-thing" in tine_json(
        capsys, "bisect", "reset", *where, code=1)["error"]["message"]  # fmt: skip
    mint = ("serve", "--root", "srv", "--tenant", "Not A Tenant", "token", "mint")
    assert "tenant" in tine_json(capsys, *mint, code=1)["error"]["message"]
