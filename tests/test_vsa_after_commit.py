"""A VSA is written only for a ref that really moved, whoever moved it."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from opentine.graph import Run
from opentine.remote import (
    FilesystemObjectStore,
    Identity,
    LocalKeyProvider,
    RemoteApp,
    RemoteService,
    RoleAuthorizationPolicy,
    SQLiteBackend,
    StaticTokenIdentityProvider,
)
from opentine.remote._admission_policy import PolicyCheck, parse_policy
from opentine.remote._quota import QuotaAdmission
from opentine.remote._vsa import TrustPolicyAdmission, directory_sink
from opentine.repository import Repo

WRITER = Identity("w", "acme", ("writer",))
PREFIX = "/v1/tenants/acme"


class Remote:
    def __init__(self, tmp_path: Path):
        self.vsa = tmp_path / "vsa"
        self.service = RemoteService(
            FilesystemObjectStore(tmp_path / "objects", LocalKeyProvider(b"k" * 32)),
            SQLiteBackend(tmp_path / "remote.sqlite3"),
            StaticTokenIdentityProvider({"w": WRITER}),
            RoleAuthorizationPolicy(),
        )
        self.policy("heads/*")
        local = Repo.init(tmp_path / "local")
        self.run, self.other = (local.put_run(Run(id=name)).run_id for name in ("a", "b"))
        self.service.install_pack(WRITER, "acme", local.pack())
        app = RemoteApp(self.service, tmp_path / "state")
        self.http = httpx.Client(base_url="http://remote", transport=httpx.WSGITransport(app=app),
                                 headers={"Authorization": "Bearer w"})  # fmt: skip

    def policy(self, *refs: str, **options) -> None:
        document = {"kind": "opentine.admission-policy", "version": 1, "refs": list(refs)}
        check = PolicyCheck([parse_policy("prod", json.dumps(document).encode())])
        options.setdefault("sink", directory_sink(self.vsa))
        self.admission = self.service.admission = TrustPolicyAdmission(check, **options)

    def written(self) -> int:
        files = len(list(self.vsa.rglob("*.json")))
        assert files == len(self.admission.recent)
        return files

    def refs(self) -> dict[str, str]:
        return self.service.index.list_refs("acme")

    def transaction(self, *rows):
        updates = [{"name": name, "new": new, "expected_old": old} for name, new, old in rows]
        return self.http.post(f"{PREFIX}/ref-txn", json={"updates": updates})


@pytest.fixture
def remote(tmp_path: Path) -> Remote:
    return Remote(tmp_path)


def test_a_transaction_with_one_refused_ref_leaves_no_vsa_and_names_the_ref(remote: Remote):
    reply = remote.transaction(("heads/main", remote.run, None), ("tags/v1", remote.run, None))
    assert reply.status_code == 403
    assert reply.json() == {"error": "forbidden: the trust policy does not admit tags/v1"}
    assert remote.refs() == {} and remote.written() == 0
    remote.policy("heads/*", "tags/*")
    reply = remote.transaction(("heads/main", remote.run, None), ("tags/v1", remote.run, None))
    assert reply.status_code == 200 and remote.written() == 2


def test_a_compare_and_swap_conflict_leaves_no_vsa(remote: Remote):
    assert remote.transaction(("heads/main", remote.run, None)).status_code == 200
    assert remote.written() == 1
    assert remote.transaction(("heads/main", remote.other, remote.other)).status_code == 409
    body = {"new": remote.other, "expected_old": remote.other}
    assert remote.http.put(f"{PREFIX}/refs/heads/main", json=body).status_code == 409
    assert remote.refs() == {"heads/main": remote.run} and remote.written() == 1


def test_a_move_that_fails_in_the_index_leaves_no_vsa(remote: Remote, monkeypatch):
    def broken(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(remote.service.index, "update_refs", broken)
    monkeypatch.setattr(remote.service.index, "update_ref", broken)
    assert remote.transaction(("heads/main", remote.run, None)).status_code == 500
    with pytest.raises(OSError, match="disk full"):
        remote.service.update_ref(WRITER, "acme", "heads/main", remote.run, None)
    assert remote.written() == 0


def test_a_lost_task_race_leaves_no_vsa(remote: Remote, monkeypatch):
    remote.policy("coord/*")
    tasks = f"{PREFIX}/coord/tasks"
    monkeypatch.setattr(remote.service.index, "update_ref", lambda *_args: False)
    assert remote.http.post(tasks, json={"task": "t", "title": "T"}).status_code == 409
    assert remote.written() == 0
    monkeypatch.undo()
    assert remote.http.post(tasks, json={"task": "t", "title": "T"}).status_code == 201
    assert remote.written() == 1


def test_an_import_that_does_not_land_leaves_no_vsa(remote: Remote, monkeypatch):
    def send(refs: dict[str, str]) -> int:
        return remote.http.post(f"{PREFIX}/import", json={"refs": refs}).status_code

    assert send({"heads/a": remote.run, "tags/v1": remote.run}) == 403
    with monkeypatch.context() as patch:
        patch.setattr(remote.service.index, "update_refs", lambda *_args: False)
        assert send({"heads/a": remote.run}) == 409
    assert remote.refs() == {} and remote.written() == 0
    assert send({"heads/a": remote.run, "heads/b": remote.other}) == 200
    assert remote.written() == 2


def test_a_vsa_that_cannot_be_written_does_not_undo_the_push(remote: Remote, capsys):
    def full(tenant, document):
        raise OSError("disk full")

    remote.policy("heads/*", sink=full)
    reply = remote.transaction(("heads/a", remote.run, None), ("heads/b", remote.run, None))
    assert reply.status_code == 200 and set(remote.refs()) == {"heads/a", "heads/b"}
    assert capsys.readouterr().err.count("its VSA was not written: disk full") == 2
    remote.policy("heads/*")  # pushing the same ref again writes the missing VSA
    assert remote.transaction(("heads/a", remote.run, remote.run)).status_code == 200
    assert remote.written() == 1


def test_an_inner_policy_records_only_what_committed(remote: Remote):
    inner = TrustPolicyAdmission()
    remote.policy("heads/*", inner=QuotaAdmission(rate=100, burst=100, inner=inner))
    assert remote.transaction(("tags/v1", remote.run, None)).status_code == 403
    assert not inner.recent
    assert remote.transaction(("heads/a", remote.run, None)).status_code == 200
    assert len(inner.recent) == remote.written() == 1


def test_the_audit_row_names_the_new_object_of_every_ref(remote: Remote):
    rows = (("heads/a", remote.run, None), ("heads/b", remote.other, None))
    assert remote.transaction(*rows).status_code == 200
    refs = {"heads/c": remote.run, "heads/d": remote.other}
    assert remote.http.post(f"{PREFIX}/import", json={"refs": refs}).status_code == 200
    with remote.service.index._connect() as database:
        found = database.execute("SELECT details FROM audit WHERE action='update_ref'").fetchall()
    moved = [json.loads(details) for (details,) in found]
    assert [dict(zip(row["names"], row["oids"], strict=True)) for row in moved] == [
        {"heads/a": remote.run, "heads/b": remote.other}, refs]  # fmt: skip
