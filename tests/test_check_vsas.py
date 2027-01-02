"""``tine repo serve check-vsas``: old admission VSAs against the server's audit log."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from opentine import cli
from opentine._canon_json import compact_sorted_ascii
from opentine._signing_keys import load_ed25519_private
from opentine._vsa_verify import classify
from opentine.intoto import sign_statement
from opentine.remote import _audit_read, _vsa_records, _vsa_resign
from opentine.remote._audit import GENESIS
from opentine.remote._vsa import build_vsa, directory_sink
from opentine.remote.backend import SQLiteBackend
from opentine.remote.interfaces import AuditEvent
from opentine.remote.security import LocalKeyProvider

DATA = Path(__file__).parent / "data" / "admission_records_0.99.20.json"
OLD, NEW = "11" * 32, "22" * 32  # the fixture's server key, and the one that replaces it
START = datetime(2026, 1, 1, tzinfo=UTC)
X, Y = "run:sha256:" + "a" * 64, "run:sha256:" + "b" * 64


@pytest.fixture(autouse=True)
def room(tmp_path, monkeypatch):
    monkeypatch.setenv("TINE_KMS_KEY", base64.b64encode(b"\x07" * 32).decode())
    monkeypatch.delenv("TINE_REMOTE_TENANT", raising=False)
    monkeypatch.setattr(_audit_read.time, "sleep", lambda _seconds: None)
    monkeypatch.chdir(tmp_path)
    for name, text in (("old.key", OLD), ("new.key", NEW)):
        Path(name).write_text(text, encoding="utf-8")
        Path(name).chmod(0o600)


def check(capsys, *more: str, key: bool = True) -> tuple[int, dict]:
    argv = ["repo", "serve", "--root", "srv", "check-vsas", "--vsa-dir", "vsa", "--json", *more]
    code = 0
    capsys.readouterr()
    try:
        cli.main([*argv, *(["--vsa-signing-key", "old.key"] if key else [])])
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    return code, json.loads(capsys.readouterr().out)


class Server:
    """A server's log and VSA folder, written at the times a test names."""

    def __init__(self):
        key = LocalKeyProvider.from_env().derive_audit_key()
        self.index = SQLiteBackend("srv/metadata.sqlite3", audit_key=key)
        self.names: dict[str, str] = {}
        self.rows = 0
        self.log(0, "read_ref", "ok", {"refs": 0})

    def log(self, at: float, action: str, outcome: str, details: dict, tenant="acme") -> None:
        self.rows += 1
        when = (START + timedelta(seconds=at)).isoformat()
        event = AuditEvent(f"e{self.rows}", when, tenant, "dev", action, outcome, details)
        self.index.append(event)

    def move(self, at: float, ref="heads/main", oid=X, outcome="ok", old=None) -> None:
        self.log(at, "update_ref", outcome, {"expected_old": old, "name": ref, "new": oid})
        if outcome == "ok":
            self.hold(ref, oid)

    def hold(self, ref: str, oid: str) -> None:
        """Point *ref* at *oid* and log nothing."""
        with self.index._connect() as database:
            database.execute("INSERT OR REPLACE INTO refs(tenant,name,oid) VALUES('acme',?,?)",
                             (ref, oid))  # fmt: skip

    def txn(self, at: float, *rows: tuple[str, str], oids: bool, outcome="ok") -> None:
        details = {"names": [name for name, _ in rows], "txn": True}
        details |= {"name": rows[0][0], "new": rows[0][1]}
        details |= {"oids": [oid for _, oid in rows]} if oids else {}
        self.log(at, "update_ref", outcome, details)
        for ref, oid in rows if outcome == "ok" else ():
            self.hold(ref, oid)

    def refused(self, at: float) -> None:
        self.log(at, "update_ref", "denied", {"error": "PermissionError"})

    def admit(self, label: str, at: float, ref="heads/main", oid=X, key: str | None = OLD,
              policy="prod", folder="acme", tenant="acme") -> Path:  # fmt: skip
        """What ``admit`` wrote before 0.99.22: a record, whatever became of the move."""
        stamp = (START + timedelta(seconds=int(at))).strftime("%Y-%m-%dT%H:%M:%SZ")
        document = build_vsa(tenant, ref, oid, ["L"], policy_uri=policy, time_verified=stamp)
        before = set(Path("vsa").rglob("*.json"))
        directory_sink("vsa")(folder, sign_statement(document, key) if key else document)
        (path,) = set(Path("vsa").rglob("*.json")) - before
        self.names[path.name] = label
        return path

    def states(self, capsys, *more: str, key: bool = True) -> dict[str, tuple[str, str]]:
        self.log(5000, "read_ref", "ok", {})  # the log goes on after the records
        rows = check(capsys, *more, key=key)[1]["records"]
        return {self.names.get(r["file"], r["file"]): (r["state"], r.get("reason", ""))
                for r in rows}  # fmt: skip


@pytest.fixture
def server() -> Server:
    return Server()


def _old_server() -> dict:
    """The files a real 0.99.20 server left, rebuilt row for row with their own hashes."""
    data = json.loads(DATA.read_text(encoding="utf-8"))
    index = SQLiteBackend("srv/metadata.sqlite3", audit_key=b"k" * 32)
    with index._connect() as database:
        columns = ",".join(data["columns"])
        marks = ",".join("?" * len(data["columns"]))
        database.executemany(f"INSERT INTO audit({columns}) VALUES({marks})", data["rows"])
        database.executemany("INSERT INTO refs(tenant,name,oid) VALUES(?,?,?)", data["refs"])
    Path("srv/metadata.sqlite3.audit-head").write_bytes(data["anchor"].encode())
    Path("vsa/acme").mkdir(parents=True)
    for record in data["records"]:
        Path("vsa/acme", record["file"]).write_bytes(record["text"].encode())
    return {record["file"]: record["push"] for record in data["records"]}


def _later_entry() -> None:
    """An hour on, the same server answers one more request."""
    key = LocalKeyProvider.from_env().derive_audit_key()
    event = AuditEvent("later", "2027-01-02T00:00:00+00:00", "acme", "dev", "read_ref", "ok", {})
    SQLiteBackend("srv/metadata.sqlite3", audit_key=key).append(event)


def _tree() -> dict[str, tuple]:
    files = [p for top in ("srv", "vsa") for p in Path(top).rglob("*") if p.is_file()]
    return {str(p): (p.read_bytes(), p.stat().st_mtime_ns) for p in files}


def test_records_of_a_real_0_99_20_server(capsys):
    pushes = _old_server()
    _later_entry()
    before = _tree()
    code, result = check(capsys)
    assert code == 4 and result["ok"] is False and _tree() == before
    assert result["counts"] == {"confirmed": 12, "unsupported": 1, "undetermined": 6, "invalid": 0}
    found = {(pushes[r["file"]], r["ref"], r["state"]) for r in result["records"]}
    assert {row for row in found if row[2] != "confirmed"} == {
        ("conflict-put", "heads/a", "undetermined"),  # a second or two after the winner,
        ("conflict-txn", "heads/a", "undetermined"),  # whose file may stand for two pushes
        ("refused-txn", "heads/d", "unsupported"),
        ("refused-then-retried", "heads/e", "undetermined"),  # the log cannot tell it
        ("retry-accepted", "heads/e", "undetermined"),  # from its retry, 7 seconds later
        ("ok-txn2", "heads/c", "undetermined"),  # not the first ref of its transaction
        ("retry-accepted", "tags/v2", "undetermined"),
    }


def test_the_log_must_go_on_for_ten_minutes_to_rule_a_push_out(capsys):
    _old_server()  # its log ends 74 seconds after the first push
    code, result = check(capsys)
    assert code == 1
    assert result["counts"] == {"confirmed": 12, "unsupported": 0, "undetermined": 7, "invalid": 0}


def test_confirmed_records_are_signed_again_and_nothing_else_is(capsys):
    _old_server()
    before = _tree()
    code, result = check(capsys, "--output", "new", "--key-file", "new.key")
    signed, old, new = result["signed"], _public(OLD), _public(NEW)
    written = sorted(Path("new/acme").iterdir())
    assert code == 1 and signed["written"] == len(written) == 12 and _tree() == before
    assert signed["public_key"] == base64.urlsafe_b64encode(new).decode().rstrip("=")
    envelopes = [json.loads(path.read_bytes()) for path in written]
    good = {r["file"] for r in result["records"] if r["state"] == "confirmed"}
    sources = [json.loads(Path("vsa/acme", name).read_bytes()) for name in good]
    assert {e["payload"] for e in envelopes} == {s["payload"] for s in sources}
    for envelope in envelopes:
        subject = json.loads(base64.b64decode(envelope["payload"]))["subject"][0]["name"]
        assert classify(envelope, new, subject) == "valid"
        assert classify(envelope, old, subject) == "bad-signature"


def _public(seed: str) -> bytes:
    return load_ed25519_private(seed).public_key().public_bytes_raw()


@pytest.mark.parametrize(
    ("more", "says"),
    [
        (("--output", "new"), "go together"),
        (("--key-file", "new.key"), "go together"),
        (("--output", "new", "--key-file", "old.key"), "the new key is the old key"),
        (("--output", "vsa", "--key-file", "new.key"), "already exists"),
        (("--output", "vsa/acme/new", "--key-file", "new.key"), "inside the folder"),
        (("--output", "full", "--key-file", "new.key"), "already exists"),
        (("--output", "empty", "--key-file", "new.key"), "already exists"),
        (("--output", ".", "--key-file", "new.key"), "already exists"),
        (("--tenant", "../x"), "cannot name a tenant"),
    ],
)
def test_an_unsafe_upgrade_is_refused_before_anything_is_written(server, capsys, more, says):
    server.admit("a", 10)
    Path("full").mkdir()
    Path("full/kept").write_bytes(b"")
    Path("empty").mkdir()
    before = sorted(Path().rglob("*"))
    code, result = check(capsys, *more)
    assert code == 2 and says in result["error"]["message"]
    assert sorted(Path().rglob("*")) == before


def test_an_upgrade_needs_the_old_key(server, capsys):
    server.admit("a", 10)
    code, result = check(capsys, "--output", "new", "--key-file", "new.key", key=False)
    assert code == 2 and "needs the old key" in result["error"]["message"]


@pytest.mark.parametrize("more", [(), ("--output", "new", "--key-file", "new.key")])
def test_a_missing_folder_is_named(server, capsys, more):
    code, result = check(capsys, "--vsa-dir", "nah", *more)
    assert code == 1 and "no VSA folder at nah" in result["error"]["message"]


def test_a_refused_push_is_told_from_its_retry_only_ten_minutes_later(server, capsys):
    for start, gap, ref in ((10, 590, "heads/soon"), (2000, 620, "heads/late")):
        server.admit(f"refused {ref}", start, ref=ref, policy="v1")
        server.refused(start + 0.2)
        server.admit(f"accepted {ref}", start + gap, ref=ref, policy="v2")
        server.move(start + gap + 0.2, ref=ref)
    found = {name: state for name, (state, _) in server.states(capsys).items()}
    assert found == {
        "refused heads/soon": "undetermined",
        "accepted heads/soon": "undetermined",
        "refused heads/late": "unsupported",
        "accepted heads/late": "confirmed",
    }


def test_a_move_within_five_seconds_confirms_and_one_within_ten_leaves_a_doubt(server, capsys):
    for ref, gap in (("heads/a", 5), ("heads/b", 6), ("heads/c", 601), ("heads/d", 602)):
        server.admit(ref, 10, ref=ref)
        server.move(10 + gap, ref=ref)
    found = {name: state for name, (state, _) in server.states(capsys).items()}
    assert found == {"heads/a": "confirmed", "heads/b": "undetermined",
                     "heads/c": "undetermined", "heads/d": "unsupported"}  # fmt: skip


def test_equal_pushes_in_one_second_share_a_file_that_stays_a_candidate(server, capsys):
    server.admit("two pushes", 13)
    server.move(13.05, old=X)
    server.admit("refused", 14)
    server.txn(14.4, ("heads/main", X), ("heads/s", Y), oids=False)  # the other one of :13
    server.refused(15.2)
    states = server.states(capsys)
    assert states["two pushes"][0] == "confirmed" and states["refused"][0] == "undetermined"


def test_an_unrelated_refusal_does_not_rule_a_slow_push_out(server, capsys):
    server.admit("slow and accepted", 16)
    server.refused(17)
    server.admit("lost", 23)
    server.move(24.03)
    server.move(24.5, outcome="conflict")
    assert {state for state, _ in server.states(capsys).values()} == {"undetermined"}


def test_a_record_under_a_key_not_given_is_still_a_candidate(server, capsys):
    server.admit("refused", 10)
    server.admit("accepted", 13, key=NEW)
    server.move(13.1)
    states = server.states(capsys)
    assert states["refused"][0] == "undetermined"
    assert states["accepted"][0] == "invalid" and "every key" in states["accepted"][1]
    Path("new.pub").write_text(_public(NEW).hex(), encoding="utf-8")
    both = server.states(capsys, "--pubkey", "new.pub")
    assert {state for state, _ in both.values()} == {"undetermined"}


def test_records_signed_by_each_given_key_are_confirmed(server, capsys):
    server.admit("first key", 10)
    server.move(10.1)
    server.admit("second key", 700, key=NEW)
    server.move(700.1)
    for name, seed in (("old.pub", OLD), ("new.pub", NEW)):
        Path(name).write_text(_public(seed).hex(), encoding="utf-8")
    states = server.states(capsys, "--pubkey", "old.pub", "--pubkey", "new.pub", key=False)
    assert set(states.values()) == {("confirmed", "")}


@pytest.mark.parametrize("damage", ["cut", "misplaced", "renamed"])
def test_a_damaged_or_misplaced_record_still_blocks_a_confirmation(server, capsys, damage):
    server.admit("crashed", 10, policy="v1")
    path = server.admit("accepted", 40, policy="v2")
    server.move(40.2)
    if damage == "cut":
        path.write_bytes(path.read_bytes()[:300])
    elif damage == "renamed":
        path.rename(path.with_name("kept.json"))
        server.names["kept.json"] = "accepted"
    else:
        Path("vsa/beta").mkdir()
        path.rename(Path("vsa/beta", path.name))
    states = server.states(capsys)
    assert states["accepted"][0] == "invalid" and states["crashed"][0] == "undetermined"


@pytest.mark.parametrize("damage", ["altered", "altered and renamed", "stray", "cut stray"])
def test_a_file_that_may_hide_the_accepted_record_blocks_a_confirmation(server, capsys, damage):
    server.admit("crashed", 10, policy="v1")
    path = server.admit("accepted", 40, policy="v2")
    server.move(40.2)
    server.admit("elsewhere", 10, tenant="beta", folder="beta")
    server.log(10.1, "update_ref", "ok", {"name": "heads/main", "new": X}, tenant="beta")
    if damage.startswith("altered"):
        envelope = json.loads(path.read_bytes())
        statement = base64.b64decode(envelope["payload"]).replace(b"heads/main", b"heads/mahn")
        envelope["payload"] = base64.b64encode(statement).decode()
        path.write_bytes(compact_sorted_ascii(envelope))
        if damage.endswith("renamed"):
            path.rename(path.with_name("kept.json"))
    else:
        path = path.rename(Path("vsa", path.name))
        if damage.startswith("cut"):
            path.write_bytes(path.read_bytes()[:300])
    for more in ((), ("--tenant", "acme")):
        states = server.states(capsys, *more)
        assert states["crashed"][0] == "undetermined"
        # A stray file that says nothing may be any tenant's.
        if not more:
            assert states["elsewhere"][0] == ("undetermined" if "cut" in damage else "confirmed")


def test_a_record_in_another_tenants_folder_counts_when_one_tenant_is_checked(server, capsys):
    server.admit("crashed", 10, policy="v1")
    path = server.admit("accepted", 40, policy="v2")
    server.move(40.2)
    server.admit("b", 10, tenant="beta", folder="beta")
    path.rename(Path("vsa/beta", path.name))
    states = server.states(capsys, "--tenant", "acme")
    assert {name: state for name, (state, _) in states.items()} == {
        "crashed": "undetermined", "accepted": "invalid"}  # fmt: skip


def test_a_spare_copy_or_a_desktops_file_in_the_folder_blocks_nothing(server, capsys):
    path = server.admit("a", 10)
    server.move(10.1)
    path.with_name("spare.json").write_bytes(path.read_bytes())
    path.with_name(".DS_Store").write_bytes(b"Bud1")
    Path("vsa/Thumbs.db").write_bytes(b"")
    assert server.states(capsys)["a"] == ("confirmed", "")


@pytest.mark.parametrize("name", ["{}.bak", "{}", "{}.js", "{}.json.bak", "notes.txt"])
def test_a_damaged_record_blocks_a_confirmation_whatever_its_name(server, capsys, name):
    server.admit("crashed", 10, policy="v1")
    path = server.admit("accepted", 12, policy="v2")
    server.move(12.2)
    path.write_bytes(path.read_bytes()[:300])
    path.rename(path.with_name(name.format(path.stem)))
    assert server.states(capsys)["crashed"][0] == "undetermined"
    code, result = check(capsys, "--output", "new", "--key-file", "new.key")
    assert code == 4 and result["signed"]["written"] == 0


def test_a_file_the_server_is_still_writing_is_read_again(server, capsys, monkeypatch):
    server.admit("a", 10)
    server.move(10.1)
    path = server.admit("new", 4999, ref="heads/new")
    body = path.read_bytes()
    path.write_bytes(b"")
    waits = []

    def sleep(seconds):
        waits.append(seconds)
        path.write_bytes(body)

    monkeypatch.setattr(_vsa_records.time, "sleep", sleep)
    states = server.states(capsys)
    assert waits == [_vsa_records.SETTLE]
    assert states["a"] == ("confirmed", "") and states["new"][0] == "undetermined"


@pytest.mark.parametrize(
    ("action", "outcome", "details"),
    [
        ("update_ref", "denied", {"error": "PermissionError"}),
        ("update_ref@scoped", "denied", {"requested_tenant": "acme"}),
        ("request", "error", {"error": "ValueError", "requested_tenant": "acme"}),
        ("retag", "denied", {"requested_tenant": "acme"}),
        ("promote", "denied", {"requested_tenant": "acme"}),
        ("force_update_ref", "denied", {"requested_tenant": "acme"}),
        ("update_ref", "conflict", {"name": "import"}),
    ],
)
def test_every_kind_of_refusal_stops_a_confirmation(server, capsys, action, outcome, details):
    server.admit("refused, its retry missing", 10)
    where = "other" if outcome == "error" else "acme"
    server.log(10.2, action, outcome, details, tenant=where)
    server.move(13)
    server.admit("control", 100, oid=Y)
    server.log(100.2, "fetch", "denied", {"requested_tenant": "acme"})
    server.move(100.4, oid=Y)
    states = server.states(capsys)
    assert states["refused, its retry missing"][0] == "undetermined"
    assert states["control"][0] == "confirmed"


def test_the_loser_of_a_slow_push_is_not_confirmed(server, capsys):
    server.admit("accepted after 65 seconds", 0)
    server.admit("lost", 20)
    server.move(65)
    server.move(66, outcome="conflict")
    assert {state for state, _ in server.states(capsys).values()} == {"undetermined"}


@pytest.mark.parametrize("oid", [X, None])
def test_a_failed_push_of_the_object_beside_the_move_stops_a_confirmation(server, capsys, oid):
    server.admit("its record is missing or its push lost", 10)
    if oid:
        server.move(11, outcome="conflict")
    else:  # a transaction that does not say what this ref was to hold
        server.txn(11, ("heads/other", Y), ("heads/main", X), oids=False, outcome="conflict")
    server.move(12)
    assert {state for state, _ in server.states(capsys).values()} == {"undetermined"}


def test_a_push_that_lands_while_the_folder_is_read_is_no_proof(server, capsys, monkeypatch):
    server.admit("slow", 10, policy="v1")
    read = _vsa_records.read_records

    def reading(*args, **more):
        found = read(*args, **more)
        server.admit("accepted", 13, policy="v2")
        server.move(13.1)
        return found

    monkeypatch.setattr(_vsa_records, "read_records", reading)
    (row,) = check(capsys)[1]["records"]
    assert row["state"] == "undetermined"


@pytest.mark.parametrize("second", [10, 11])
def test_one_move_never_confirms_two_records(server, capsys, second):
    server.admit("first", 10, policy="v1")
    server.admit("second", second, policy="v2")
    server.move(second + 0.5)
    assert {state for state, _ in server.states(capsys).values()} == {"undetermined"}


@pytest.mark.parametrize("ref", ["coord/tasks/t1", "coord/leases/t1"])
def test_a_coord_ref_is_never_confirmed(server, capsys, ref):
    server.move(10.3, ref=ref)  # the coord route, which left no record
    server.admit("refused", 10, ref=ref)
    server.log(10.7, "update_ref", "error", {"error": "KeyError"})
    server.admit("its server died", 1000, ref=ref)
    server.move(1000.4, ref=ref, old=X)
    states = server.states(capsys)
    assert {state for state, _ in states.values()} == {"undetermined"}
    assert "coord/" in states["refused"][1]


def test_a_refusal_later_in_the_records_second_stops_a_confirmation(server, capsys):
    server.move(10.3)
    server.admit("refused, the other record missing", 10)
    server.log(10.7, "update_ref", "error", {"error": "KeyError"})
    server.admit("control", 20, oid=Y)
    server.move(20.3, oid=Y, old=X)
    server.refused(21.1)
    assert [state for state, _ in server.states(capsys).values()] == ["undetermined", "confirmed"]


@pytest.mark.parametrize("apart", [0.0, 130.0])
def test_a_ref_that_moved_away_and_back_without_rows_is_undetermined(server, capsys, apart):
    server.admit("held", 100)
    server.move(100.1)
    # Another push of X in second 100 left the same file. It moved the ref back after this one.
    server.admit("accepted, without a row", 100 + apart, oid=Y)
    server.admit("refused much later", 2000, oid=Y)
    states = server.states(capsys)
    assert states["accepted, without a row"][0] == "undetermined"
    assert states["refused much later"][0] == "unsupported"


@pytest.mark.parametrize(
    ("error", "state"), [("OSError", "undetermined"), ("KeyError", "unsupported")]
)
def test_a_failure_to_write_the_log_is_not_a_refusal(server, capsys, error, state):
    server.admit("perhaps moved", 10)
    server.log(10.2, "update_ref", "error", {"error": error})
    assert server.states(capsys)["perhaps moved"][0] == state


def test_a_slow_push_that_has_not_failed_stays_a_candidate(server, capsys):
    server.admit("slow or dead", 10, policy="v1")
    server.admit("near", 40, policy="v2")
    server.move(40.5)
    assert {state for state, _ in server.states(capsys).values()} == {"undetermined"}


def test_a_refused_record_is_not_confirmed_when_its_retry_is_missing(server, capsys):
    server.admit("refused", 10)
    server.refused(10.2)
    server.move(13)
    assert server.states(capsys)["refused"][0] == "undetermined"


def test_pushing_the_same_object_again_ten_minutes_apart_confirms_each_record(server, capsys):
    for at in (10, 620, 1230):
        server.admit(f"push {at}", at)
        server.move(at + 0.3, old=X)
    assert set(server.states(capsys).values()) == {("confirmed", "")}


def test_a_lost_compare_and_swap_then_a_win(server, capsys):
    server.admit("lost", 10)
    server.move(10.1, outcome="conflict")
    server.admit("won", 720)
    server.move(720.1)
    states = server.states(capsys)
    assert states["won"][0] == "confirmed" and states["lost"][0] == "unsupported"


def test_a_move_of_another_ref_object_or_tenant_supports_nothing(server, capsys):
    server.admit("a", 10)
    server.move(10.1, ref="heads/other")
    server.move(10.2, oid=Y)
    server.log(10.3, "update_ref", "ok", {"name": "heads/main", "new": X}, tenant="beta")
    assert server.states(capsys)["a"][0] == "unsupported"


@pytest.mark.parametrize("oids", [False, True])
def test_every_ref_of_a_transaction_is_checkable_once_its_row_names_objects(server, capsys, oids):
    server.admit("head", 10)
    server.admit("tag", 10, ref="tags/v1", oid=Y)
    server.txn(10.2, ("heads/main", X), ("tags/v1", Y), oids=oids)
    states = server.states(capsys)
    assert states["head"][0] == "confirmed"
    assert states["tag"][0] == ("confirmed" if oids else "undetermined")


def test_a_move_without_a_row_is_not_called_unsupported(server, capsys):
    server.admit("crashed after the move", 10)
    server.move(900, oid=Y, old=X)  # so the ref did hold X
    server.admit("still there", 10, ref="heads/now", oid=Y)
    server.index.update_ref("acme", "heads/now", Y, None)
    assert {state for state, _ in server.states(capsys).values()} == {"undetermined"}


def test_pushing_again_does_not_turn_a_lost_entry_into_unsupported(server, capsys):
    server.admit("crashed after the move", 10)
    server.admit("again", 700)
    server.move(700.1, old=X)
    server.move(1400, oid=Y, old=X)
    server.admit("refused", 2100)
    server.move(2900, oid=Y, old=Y)
    states = server.states(capsys)
    assert states["crashed after the move"][0] == "undetermined"
    assert states["again"][0] == "confirmed" and states["refused"][0] == "unsupported"


def test_an_accepted_push_without_a_row_whose_retry_conflicts_is_undetermined(server, capsys):
    server.admit("accepted", 10)  # the server died between the move and its row
    server.move(12, outcome="conflict")  # a newer server leaves no record of this one
    server.move(100, oid=Y, old=X)
    assert server.states(capsys)["accepted"][0] == "undetermined"


@pytest.mark.parametrize("how", ["txn", "deleted", "moved back", "held already"])
def test_a_move_without_a_row_stays_possible_when_the_log_does_not_exclude_it(server, capsys, how):
    server.admit("first", 10, oid=X if how == "held already" else Y)
    server.move(10.1, oid=X if how == "held already" else Y)
    server.admit("perhaps", 1000)
    if how == "txn":  # its row does not say what the ref held before
        server.txn(3000, ("heads/main", Y), oids=True)
    elif how == "deleted":
        server.log(3000, "admin_delete_ref", "ok", {"name": "heads/main", "expected_old": None})
        server.move(3001, oid=Y)
    elif how == "moved back":
        server.admit("back", 3000, oid=Y)
    assert server.states(capsys)["perhaps"][0] == "undetermined"


def test_a_ref_deleted_from_a_known_object_keeps_the_log_whole(server, capsys):
    server.move(10.1, oid=Y)
    server.admit("refused", 1000)
    server.log(3000, "admin_delete_ref", "ok", {"name": "heads/main", "expected_old": Y})
    with server.index._connect() as database:
        database.execute("DELETE FROM refs")
    assert server.states(capsys)["refused"][0] == "unsupported"


def test_a_record_from_a_hole_in_the_log_is_undetermined(server, capsys):
    server.move(5, ref="heads/other")
    server.admit("in the hole", 100)
    server.move(100.1)
    server.move(300, oid=Y)
    _sql("DELETE FROM audit WHERE sequence IN (3, 4)")
    key = LocalKeyProvider.from_env().derive_audit_key()
    server.index = SQLiteBackend("srv/metadata.sqlite3", audit_key=key,
                                 reanchor_audit_head=server.index.audit_head())  # fmt: skip
    server.move(900, oid=Y)
    server.admit("after it", 2000)
    states = server.states(capsys)
    assert states["in the hole"] == ("undetermined", "the log has missing entries")
    assert states["after it"][0] == "unsupported"


def test_what_the_log_does_not_cover_is_undetermined(server, capsys):
    server.admit("before", -100)
    server.admit("elsewhere", 10, tenant="beta", folder="beta")
    states = server.states(capsys)
    assert states["before"] == ("undetermined", "it is older than the log")
    assert states["elsewhere"] == ("undetermined", "the log has no entry for this tenant")
    server.admit("last", 4990)
    assert "the log ends" in server.states(capsys)["last"][1]


def test_unsigned_and_unchecked_records_are_never_confirmed(server, capsys):
    server.admit("unsigned", 10, key=None)
    server.move(10.1)
    server.admit("unsigned and refused", 100, ref="heads/x", key=None)
    states = server.states(capsys)
    assert states["unsigned"][0] == "undetermined" and "unsigned" in states["unsigned"][1]
    assert states["unsigned and refused"][0] == "unsupported"
    server.admit("signed", 200, oid=Y)
    server.move(200.1, oid=Y)
    assert "no key was given" in server.states(capsys, key=False)["signed"][1]


def test_invalid_records(server, capsys):
    server.move(10.1)
    server.admit("other key", 10, key=NEW)
    server.admit("wrong folder", 10, folder="beta")
    moved = server.admit("renamed", 11)
    moved.rename(moved.with_name("0" * 64 + ".json"))
    edited = server.admit("edited", 12)
    edited.write_bytes(edited.read_bytes().replace(b"payload", b"paxload"))
    Path("vsa/acme/notes.txt").write_bytes(b"hello")
    Path("vsa/stray.json").write_bytes(b"{}")
    rows = server.states(capsys)
    assert rows.pop("other key")[1].startswith("has a signature that no given key verifies")
    assert rows.pop("wrong folder")[1] == "names another tenant than its folder"
    assert rows["0" * 64 + ".json"][1] == rows["edited"][1] == "does not match its file name"
    assert {state for state, _ in rows.values()} == {"invalid"} and len(rows) == 4


def _plant(statement: dict, name: str | None = None, body: bytes | None = None) -> None:
    body = body or compact_sorted_ascii(sign_statement(statement, OLD))
    Path("vsa/acme").mkdir(parents=True, exist_ok=True)
    Path("vsa/acme", name or hashlib.sha256(body).hexdigest() + ".json").write_bytes(body)


def _statement(**changes) -> dict:
    statement = build_vsa("acme", "heads/main", X, ["L"], time_verified="2026-01-01T00:00:10Z")
    statement["predicate"].update(changes)
    return statement


@pytest.mark.parametrize(
    ("changes", "says"),
    [
        ({"verificationResult": "FAILED"}, "does not say that the push passed"),
        ({"verificationResult": None}, "does not say that the push passed"),
        ({"resourceUri": "tine://acme/heads/Main"}, "does not name one object"),
        ({"resourceUri": "http://acme/heads/main"}, "does not name one object"),
        ({"timeVerified": "2026-01-01T00:00:10+00:00"}, "does not name one object"),
    ],
)
def test_a_signed_statement_the_server_never_writes_is_invalid(server, capsys, changes, says):
    server.move(10.1)
    _plant(_statement(**changes))
    ((state, reason),) = server.states(capsys).values()
    assert state == "invalid" and says in reason


@pytest.mark.parametrize("signed", [True, False])
def test_a_statement_without_a_result_is_invalid_and_stops_nothing(server, capsys, signed):
    server.admit("a", 10)
    server.move(10.1)
    statement = _statement()
    del statement["predicate"]["verificationResult"]
    _plant(statement, body=None if signed else compact_sorted_ascii(statement))
    states = server.states(capsys)
    assert states.pop("a")[0] == "undetermined"  # it names the same ref and object
    assert list(states.values()) == [("invalid", "does not say that the push passed")]


def test_a_statement_whose_digest_is_not_its_objects_is_invalid(server, capsys):
    statement = _statement()
    statement["subject"][0]["digest"]["sha256"] = "b" * 64
    _plant(statement)
    ((state, reason),) = server.states(capsys).values()
    assert state == "invalid" and "does not name one object" in reason


def test_records_are_listed_by_tenant_and_time(server, capsys):
    for at in (30, 10, 20):
        server.admit(f"acme {at}", at)
        server.admit(f"beta {at}", at, tenant="beta", folder="beta")
    assert list(server.states(capsys)) == [f"{t} {at}" for t in ("acme", "beta")
                                           for at in (10, 20, 30)]  # fmt: skip


def test_only_the_bytes_the_server_writes_are_a_record(server, capsys):
    envelope = sign_statement(_statement(), OLD)
    _plant({}, body=json.dumps(envelope, indent=1).encode())
    loose = json.dumps(_statement(), indent=1).encode()
    envelope["payload"] = base64.b64encode(loose).decode()
    _plant({}, body=compact_sorted_ascii(envelope))
    _plant({}, body=compact_sorted_ascii(_statement(padding="x" * (1 << 20))))
    reasons = sorted(reason for _, reason in server.states(capsys).values())
    assert reasons == ["is not a VSA as the server writes it"] * 2 + ["is too large for a record"]


def test_a_folder_that_is_no_tenant_and_a_folder_named_like_a_record(server, capsys):
    Path("vsa/_server").mkdir(parents=True)
    Path("vsa/acme", "2" * 64 + ".json").mkdir(parents=True)
    states = server.states(capsys)
    assert states["_server"] == ("invalid", "is not a tenant's folder")
    assert states["2" * 64 + ".json"] == ("invalid", "is not a regular file")


def test_too_many_records_are_refused(server, capsys, monkeypatch):
    monkeypatch.setattr(_vsa_records, "MAX_RECORDS", 2)
    for at in (10, 11, 12):
        server.admit(str(at), at)
    code, result = check(capsys)
    assert code == 1 and "more than 2 records" in result["error"]["message"]
    assert len(check(capsys, "--tenant", "acme")[1]["records"]) == 3


@pytest.mark.skipif(os.name == "nt", reason="links need a privilege on Windows")
def test_links_are_not_followed(server, capsys):
    real = server.admit("real", 10)
    server.move(10.1)
    Path("vsa/linked").symlink_to(Path("vsa/acme").resolve())
    Path("vsa/acme/" + "1" * 64 + ".json").symlink_to(real.resolve())
    states = server.states(capsys)
    assert states.pop("real")[0] == "undetermined"  # the link may hide the other candidate
    assert set(states) == {"linked", "1" * 64 + ".json"}
    assert {state for state, _ in states.values()} == {"invalid"}


def test_a_tenant_folder_that_is_a_junction_is_not_read(server, capsys, monkeypatch):
    server.admit("a", 10)  # on Windows a junction still counts as a folder
    monkeypatch.setattr(_vsa_records, "linklike", lambda path: path.name == "acme")
    assert server.states(capsys) == {"acme": ("invalid", "is a link")}


def test_oversized_and_deeply_nested_files_are_invalid(server, capsys):
    for body in (b"[" * 100_000, b" " * ((1 << 20) + 1)):
        Path("vsa/acme").mkdir(parents=True, exist_ok=True)
        Path("vsa/acme", hashlib.sha256(body).hexdigest() + ".json").write_bytes(body)
    assert {state for state, _ in server.states(capsys).values()} == {"invalid"}


def test_rows_migrated_without_authenticity_confirm_nothing(server, capsys):
    server.admit("legacy", 10)
    server.move(10.1)
    server.log(100, "audit_migration", "warning", {"legacy_rows": 2}, tenant="system")
    server.admit("later", 200, oid=Y)
    server.move(200.1, oid=Y)
    states = server.states(capsys)
    assert states["legacy"] == ("undetermined", "it is from before the log was authenticated")
    assert states["later"][0] == "confirmed"


def _sql(statement: str) -> None:
    database = sqlite3.connect("srv/metadata.sqlite3")
    database.executescript("DROP TRIGGER audit_no_update; DROP TRIGGER audit_no_delete;")
    database.execute(statement)
    database.commit()
    database.close()


@pytest.mark.parametrize("damage", ["edit", "link", "cut", "anchor", "key", "file"])
def test_a_log_that_fails_authentication_confirms_nothing(server, capsys, monkeypatch, damage):
    server.admit("a", 10)
    for at in (10.1, 11, 12):
        server.move(at)
    if damage == "edit":
        _sql("UPDATE audit SET outcome='forced' WHERE sequence=2")
    elif damage == "link":
        _sql("UPDATE audit SET prev_hash='0' WHERE sequence=3")
    elif damage == "cut":
        _sql("DELETE FROM audit WHERE sequence>2")
    elif damage == "anchor":
        Path("srv/metadata.sqlite3.audit-head").unlink()
    elif damage == "key":
        monkeypatch.setenv("TINE_KMS_KEY", base64.b64encode(b"\x08" * 32).decode())
    else:
        Path("srv/metadata.sqlite3").write_bytes(b"not a database" * 100)
    before = _tree()
    code, result = check(capsys)
    assert code == 4 and "nothing was checked" in result["error"]["message"]
    assert "records" not in result and _tree() == before


def test_a_row_the_anchor_does_not_name_yet_is_read_and_not_healed(server, capsys):
    anchor = Path("srv/metadata.sqlite3.audit-head")
    server.admit("a", 10)
    server.move(10.1)
    behind = anchor.read_bytes()
    server.log(5000, "read_ref", "ok", {})
    anchor.write_bytes(behind)
    code, result = check(capsys)
    assert code == 0 and result["ok"] is True and anchor.read_bytes() == behind


def test_rows_still_in_the_write_ahead_log_count(server, capsys):
    server.admit("a", 10)
    holder = sqlite3.connect("srv/metadata.sqlite3")  # as a running server holds it
    try:
        holder.execute("SELECT count(*) FROM audit").fetchone()
        server.move(10.1)
        wal = Path("srv/metadata.sqlite3-wal")
        assert wal.stat().st_size > 0
        before = wal.read_bytes(), Path("srv/metadata.sqlite3").read_bytes()
        assert check(capsys)[1]["counts"]["confirmed"] == 1
        assert (wal.read_bytes(), Path("srv/metadata.sqlite3").read_bytes()) == before
    finally:
        holder.close()


def _while_copying(monkeypatch, change, times: int) -> list[int]:
    """Call *change* during the first *times* copies of the database."""
    copies, copy = [], _audit_read._copy_file

    def copyfile(source, target):
        copy(source, target)
        if not source.endswith("-wal"):
            copies.append(1)
            if len(copies) <= times:
                change(len(copies))

    monkeypatch.setattr(_audit_read, "_copy_file", copyfile)
    return copies


def test_a_log_that_changes_during_the_copy_is_copied_again(server, capsys, monkeypatch):
    server.admit("a", 10)
    server.move(10.1)
    refs = server.index
    copies = _while_copying(
        monkeypatch, lambda n: refs.update_ref("acme", f"heads/n{n}", Y, None), 3
    )
    code, result = check(capsys)
    assert code == 0 and result["counts"]["confirmed"] == 1 and len(copies) == 4


def test_a_change_that_is_only_in_the_write_ahead_log_is_seen(server, capsys, monkeypatch):
    server.admit("a", 10)
    holder = sqlite3.connect("srv/metadata.sqlite3")
    try:
        holder.execute("SELECT count(*) FROM audit").fetchone()
        server.move(10.1)
        main = Path("srv/metadata.sqlite3").read_bytes()
        copies = _while_copying(
            monkeypatch, lambda n: server.index.update_ref("acme", "heads/n", Y, None), 1
        )
        assert check(capsys)[0] == 0 and len(copies) == 2
        assert Path("srv/metadata.sqlite3").read_bytes() == main
    finally:
        holder.close()


def test_a_copy_that_fails_authentication_once_is_made_again(server, capsys, monkeypatch):
    server.admit("a", 10)
    server.move(10.1)
    walk, calls = _audit_read._walk, []

    def once(*args):
        calls.append(args)
        return walk(*args) and len(calls) > 1

    monkeypatch.setattr(_audit_read, "_walk", once)
    assert check(capsys)[0] == 0 and len(calls) == 2


def test_a_log_that_never_rests_is_busy_and_not_damaged(server, capsys, monkeypatch):
    server.admit("a", 10)
    server.move(10.1)
    refs = server.index
    _while_copying(monkeypatch, lambda n: refs.update_ref("acme", f"heads/n{n}", Y, None), 999)
    code, result = check(capsys)
    assert code == 1 and "kept changing" in result["error"]["message"]
    assert "authentication" not in result["error"]["message"]


@pytest.mark.skipif(os.name == "nt", reason="flock is POSIX")
def test_the_copy_is_made_under_the_servers_append_lock(server, capsys, monkeypatch):
    import fcntl

    server.admit("a", 10)
    server.move(10.1)
    held = []

    def probe(_n):
        with open("srv/metadata.sqlite3.audit-lock", "rb") as handle:
            with pytest.raises(BlockingIOError):
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        held.append(True)

    _while_copying(monkeypatch, probe, 1)
    assert check(capsys)[0] == 0 and held


@pytest.mark.skipif(os.name == "nt", reason="named pipes are POSIX")
@pytest.mark.parametrize("name", ["metadata.sqlite3-wal", "metadata.sqlite3.audit-head"])
@pytest.mark.parametrize("make", [os.mkfifo if os.name != "nt" else None,
                                  lambda path: os.symlink("/dev/zero", path)])  # fmt: skip
def test_a_file_that_never_ends_is_refused(server, capsys, name, make):
    server.admit("a", 10)
    server.move(10.1)
    path = Path("srv", name)
    path.unlink(missing_ok=True)
    make(path)
    code, result = check(capsys)
    assert code in (1, 4) and "error" in result


def test_no_more_is_copied_than_the_file_held_and_the_disk_has(tmp_path, monkeypatch):
    source, target = tmp_path / "log", tmp_path / "copy"
    source.write_bytes(b"x" * 1000)
    _audit_read._copy_file(str(source), str(target))
    assert target.read_bytes() == b"x" * 1000
    usage = type("Usage", (), {"free": 999})
    monkeypatch.setattr(_audit_read.shutil, "disk_usage", lambda _path: usage)
    with pytest.raises(OSError, match="no room"):
        _audit_read._copy_file(str(source), str(target))


def test_a_restored_log_without_its_lock_file_is_read_and_gets_none(server, capsys):
    server.admit("a", 10)
    server.move(10.1)
    Path("srv/metadata.sqlite3.audit-lock").unlink()
    before = _tree()
    assert check(capsys)[0] == 0 and _tree() == before


def test_an_empty_log_is_not_evidence(capsys):
    server = Server.__new__(Server)
    server.names, key = {}, LocalKeyProvider.from_env().derive_audit_key()
    index = SQLiteBackend("srv/metadata.sqlite3", audit_key=key)
    assert index.audit_head() == GENESIS
    server.admit("a", 10)
    assert check(capsys)[1]["counts"]["undetermined"] == 1


def test_only_undetermined_records_exit_1_and_text_names_them(server, capsys):
    server.admit("a", 10, key=None)
    server.move(10.1)
    with pytest.raises(SystemExit) as stop:
        cli.main(["repo", "serve", "--root", "srv", "check-vsas", "--vsa-dir", "vsa"])
    out = capsys.readouterr().out
    assert stop.value.code == 1 and f"heads/main -> {X}" in out
    assert "1 records: 0 confirmed, 1 undetermined, 0 unsupported, 0 invalid" in out


@pytest.mark.skipif(os.name == "nt", reason="Windows refuses such a file name")
def test_a_file_name_cannot_drive_the_terminal(server, capsys):
    server.admit("a", 10)
    Path("vsa/acme/\x1b[2Jx[bold].json").write_bytes(b"{}")
    with pytest.raises(SystemExit) as stop:
        cli.main(["repo", "serve", "--root", "srv", "check-vsas", "--vsa-dir", "vsa"])
    out = capsys.readouterr().out
    assert stop.value.code == 4 and "\x1b" not in out and "[2Jx[bold].json" in out


def test_tenant_limits_the_check_and_an_empty_folder_is_an_error(server, capsys):
    server.admit("a", 10)
    server.move(10.1)
    server.admit("b", 10, tenant="beta", folder="beta")
    assert set(server.states(capsys)) == {"a", "b"}
    assert set(server.states(capsys, "--tenant", "acme")) == {"a"}
    code, result = check(capsys, "--tenant", "nobody")
    assert code == 1 and "no records for tenant nobody in vsa" in result["error"]["message"]


@pytest.mark.parametrize("default", [None, "acme"])
def test_a_typed_tenant_counts_even_when_it_is_the_default(server, capsys, monkeypatch, default):
    tenant = default or "default"
    if default:
        monkeypatch.setenv("TINE_REMOTE_TENANT", default)
    server.admit("a", 10, tenant=tenant, folder=tenant)
    server.move(10.1)
    server.admit("b", 10, tenant="beta", folder="beta")
    assert set(server.states(capsys)) == {"a", "b"}
    assert set(server.states(capsys, "--tenant", tenant)) == {"a"}
    with pytest.raises(SystemExit):
        cli.main(["repo", "serve", "--root", "srv", "--tenant", tenant, "check-vsas",
                  "--vsa-dir", "vsa"])  # fmt: skip
    assert "1 records: " in capsys.readouterr().out


def test_a_tenant_folder_given_by_mistake_is_named(server, capsys):
    server.admit("a", 10)
    code, result = check(capsys, "--vsa-dir", "vsa/acme")
    assert code == 2 and "give the folder above it" in result["error"]["message"]


def test_text_output_lists_twenty_and_names_the_new_key(server, capsys):
    server.admit("good", 10)
    server.move(10.1)
    for at in range(100, 122):
        server.admit(str(at), at, ref="heads/x")
    Path("vsa/.DS_Store").write_bytes(b"")
    server.log(5000, "read_ref", "ok", {})
    with pytest.raises(SystemExit) as stop:
        cli.main(["repo", "serve", "--root", "srv", "check-vsas", "--vsa-dir", "vsa", "--output",
                  "new", "--key-file", "new.key", "--vsa-signing-key", "old.key"])  # fmt: skip
    out = capsys.readouterr().out
    assert stop.value.code == 4 and "invalid  .DS_Store" in out
    assert out.count("heads/x -> ") == 20 and "and 2 more unsupported; --json lists all" in out
    assert "1 confirmed records signed again in " in out
    pin = base64.urlsafe_b64encode(_public(NEW)).decode().rstrip("=")
    assert f"new key for gates to pin: {pin} (kid " in out


@pytest.mark.parametrize("name", ["", "kept.json"])
def test_a_new_key_that_already_signed_a_record_is_refused(server, capsys, name):
    server.admit("a", 10)
    server.move(10.1)
    path = server.admit("refused", 200, key=NEW)
    path.rename(path.with_name(name or path.name))
    code, result = check(capsys, "--output", "new", "--key-file", "new.key")
    assert code == 2 and "has already signed records" in result["error"]["message"]
    assert not Path("new").exists()


def test_a_failed_upgrade_leaves_no_folder(server, capsys, monkeypatch):
    for at in (10, 1000):
        server.admit(str(at), at)
        server.move(at + 0.1)
    signed = []

    def full(statement, private):
        signed.append(statement)
        if len(signed) == 2:
            raise OSError("disk full")
        return sign_statement(statement, private)

    before = sorted(Path().iterdir())
    with monkeypatch.context() as patch:
        patch.setattr(_vsa_resign, "sign_statement", full)
        code, result = check(capsys, "--output", "p/q/new", "--key-file", "new.key")
    assert code == 1 and "disk full" in result["error"]["message"]
    assert sorted(Path().iterdir()) == before
    server.log(5000, "read_ref", "ok", {})
    code, result = check(capsys, "--output", "p/q/new", "--key-file", "new.key")
    assert code == 0 and result["signed"]["written"] == 2
    assert len(list(Path("p/q/new/acme").iterdir())) == 2 and len(list(Path("p/q").iterdir())) == 1


def test_the_new_folder_is_on_disk_before_it_gets_its_name(server, capsys, monkeypatch):
    server.admit("a", 10)
    server.move(10.1)
    done = []
    full_fsync, fsync_dir = _vsa_resign.full_fsync, _vsa_resign._fsync_dir

    def rename(operation):  # Windows may refuse it for a moment
        done.append("rename")
        return operation()

    monkeypatch.setattr(_vsa_resign, "full_fsync", lambda fd: (done.append("file"), full_fsync(fd)))
    monkeypatch.setattr(
        _vsa_resign, "_fsync_dir", lambda path: (done.append(path.name), fsync_dir(path))
    )
    monkeypatch.setattr(_vsa_resign, "retry", rename)
    assert check(capsys, "--output", "p/new", "--key-file", "new.key")[0] == 0
    assert done[:2] == ["file", "acme"] and done[2].endswith(".partial")
    assert done[3:] == ["rename", "p", ""]


def test_a_record_that_changes_before_it_is_signed_again_is_refused(server, capsys, monkeypatch):
    path = server.admit("a", 10)
    server.move(10.1)
    other = compact_sorted_ascii(sign_statement(_statement(policy={"uri": "other"}), OLD))

    def swap(*args):
        path.write_bytes(other)
        return resign(*args)

    resign = _vsa_resign.resign
    monkeypatch.setattr(_vsa_resign, "resign", swap)
    code, result = check(capsys, "--output", "new", "--key-file", "new.key")
    assert code == 1 and "changed during the check" in result["error"]["message"]
    assert not Path("new").exists()


@pytest.mark.skipif(os.name == "nt", reason="links need a privilege on Windows")
def test_a_linked_output_folder_is_refused(server, capsys):
    server.admit("a", 10)
    Path("empty").mkdir()
    Path("new").symlink_to("empty")
    code, result = check(capsys, "--output", "new", "--key-file", "new.key")
    assert code == 2 and "already exists" in result["error"]["message"]
