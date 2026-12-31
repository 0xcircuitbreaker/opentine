"""Commands that talk to a server, end to end against ``tine serve``'s app on loopback."""

from __future__ import annotations

import base64
import json
import threading
from pathlib import Path
from wsgiref.simple_server import WSGIRequestHandler, make_server

import pytest

from opentine import Run, StepKind
from opentine.remote import Identity, LocalKeyProvider, StaticTokenIdentityProvider, server
from opentine.repository import Repo
from opentine.signing import generate_ed25519
from tests.feed_helpers import node, verdict
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.test_cli_e2e_local import tine, tine_json

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")


class _Quiet(WSGIRequestHandler):
    def log_message(self, *args):
        pass


@pytest.fixture
def remote(tmp_path, monkeypatch):
    """A server for tenant ``acme``, and repositories ``a`` and ``b`` that name it ``origin``."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("TINE_REMOTE_TOKEN", raising=False)
    people = StaticTokenIdentityProvider({
        "admin-token": Identity("ann", "acme", ("admin",))})  # fmt: skip
    app = server.reference_app(tmp_path / "srv", identities=people,
                               keys=LocalKeyProvider(b"k" * 32))  # fmt: skip
    httpd = make_server("127.0.0.1", 0, app, handler_class=_Quiet)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    Path("token").write_text("admin-token\n")
    Path("token").chmod(0o600)
    url = f"http://127.0.0.1:{httpd.server_port}"
    from opentine import cli

    for name in "ab":
        Repo.init(tmp_path / name)
        cli.main(["remote", "--repo", name, "add", "origin", url, "--tenant", "acme",
                  "--token-file", str(tmp_path / "token")])  # fmt: skip
    yield url
    httpd.shutdown()
    httpd.server_close()


def _run(name: str, ref: str) -> str:
    run = Run(id=f"{ref[-6:]:0<8}", model_info="m", user_prompt="p")
    run.add_step(StepKind.model, {"text": "q"}, {"text": "a"})
    return Repo.open(name).put_run(run, ref=ref).run_id


def test_a_run_pushed_from_one_repository_is_pulled_into_another(remote, capsys):
    oid = _run("a", "heads/main")
    pushed = tine_json(capsys, "push", "origin", "--ref", "heads/main", "--repo", "a")
    assert pushed["ref"] == "heads/main" and pushed["objects"] >= 1
    tine_json(capsys, "fetch", "origin", "--ref", "heads/main", "--repo", "b")
    assert Repo.open("b").load_run(oid).model_info == "m"
    assert tine_json(capsys, "pull", "origin", "--ref", "heads/main", "--repo", "b")
    assert Repo.open("b").read_ref("heads/main") == oid
    tine(capsys, "pull", "origin", "--ref", "heads/main", "--repo", "b")


@pytest.mark.parametrize("command", ["memory", "prompt"])
def test_signed_notes_and_prompts_travel_between_repositories(remote, capsys, command):
    seed, public = generate_ed25519()
    Path("k.key").write_text(seed + "\n")
    Path("k.key").chmod(0o600)
    for name in "ab":
        tine(capsys, "memory", "trust", public, "--repo", name)
    write = {"memory": ("add", "topic", "the build needs node 20"),
             "prompt": ("push", "p1", "--template", "the build needs node 20")}  # fmt: skip
    tine(capsys, command, *write[command], "--key-file", "k.key", "--repo", "a")
    sent = tine_json(capsys, command, "sync", "--remote", "origin", "--repo", "a")
    assert len(sent["sent"]) == 1
    got = tine_json(capsys, command, "sync", "--remote", "origin", "--repo", "b")
    assert len(got["received"]) == 1
    tine(capsys, command, "sync", "--remote", "origin", "--repo", "b")
    read = {"memory": ("recall", "node"), "prompt": ("get", "p1")}
    assert "the build needs node 20" in tine(capsys, command, *read[command], "--repo", "b")


def test_a_feed_is_uploaded_and_a_wrong_token_is_refused(remote, capsys, tmp_path, monkeypatch):
    publisher = node(tmp_path, "publisher")
    tine(capsys, "feed", "publish", verdict(publisher), "--repo", "publisher")
    monkeypatch.setenv("FEED_TOKEN", "admin-token")
    push = ("feed", "push", f"{remote}/v1/tenants/acme", "--repo", "publisher")
    out = tine_json(capsys, *push, "--token-env", "FEED_TOKEN")
    assert out["size"] == 1 and out["stored"] is True
    assert "1" in tine(capsys, *push, "--token-env", "FEED_TOKEN")
    monkeypatch.setenv("FEED_TOKEN", "someone-elses")
    refused = tine_json(capsys, *push, "--token-env", "FEED_TOKEN", code=4)
    assert "someone-elses" not in json.dumps(refused)


def test_a_project_pushed_to_a_server_is_shown_from_it(remote, capsys):
    tine(capsys, "project", "init", "app", "--tenant", "acme", "--forge", "github",
         "--url", "https://github.com/acme/app", "--key-file", _key(), "--repo", "a")  # fmt: skip
    tine(capsys, "project", "push", "--remote", "origin", "--repo", "a")
    shown = tine_json(capsys, "project", "show", "--remote", "origin", "--repo", "b")
    assert shown["manifest"]["project_id"] == "app"
    assert "app" in tine(capsys, "project", "show", "--remote", "origin", "--repo", "b")


def _key() -> str:
    Path("owner.key").write_text(generate_ed25519()[0] + "\n")
    Path("owner.key").chmod(0o600)
    return "owner.key"


def test_an_operator_deletes_a_ref_from_the_servers_files(remote, capsys, tmp_path, monkeypatch):
    oid = _run("a", "heads/main")
    tine(capsys, "push", "origin", "--ref", "heads/main", "--repo", "a")
    monkeypatch.setenv("TINE_KMS_KEY", base64.b64encode(b"k" * 32).decode())
    serve = ("serve", "--root", "srv", "--tenant", "acme")
    assert tine_json(capsys, *serve, "refs")["refs"]["heads/main"]
    wrong = tine_json(capsys, *serve, "delete-ref", "heads/main", "--expect",
                      "run:sha256:" + "0" * 64, code=1)  # fmt: skip
    assert wrong
    gone = tine_json(capsys, *serve, "delete-ref", "heads/main", "--expect", oid)
    assert gone["deleted"] is True
    assert tine_json(capsys, *serve, "refs")["refs"] == {}
