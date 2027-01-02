"""``check-vsas`` against random histories of an old server whose truth is known."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import pytest

from opentine import cli
from opentine._canon_json import compact_sorted_ascii
from opentine._signing_keys import load_ed25519_private
from opentine.intoto import sign_statement
from opentine.remote._vsa import build_vsa, directory_sink
from opentine.remote.backend import SQLiteBackend
from opentine.remote.interfaces import AuditEvent
from opentine.remote.security import LocalKeyProvider
from tests import vsa_history_helpers as histories

PART = 2000
KEYS = {"first": "11" * 32, "second": "22" * 32}


@pytest.mark.parametrize("part", range(4))
def test_no_state_is_ever_wrong(part):
    wrong, seen = [], Counter()
    for seed in range(part * PART, (part + 1) * PART):
        found, states = histories.mistakes(histories.simulate(seed))
        wrong += [f"seed {seed}: {each}" for each in found]
        seen += states
    assert wrong == []
    # And it still tells something: every ordinary push is confirmed, and refusals are seen.
    assert seen["ordinary"] > PART // 2 and seen["ordinary confirmed"] == seen["ordinary"]
    assert seen["unsupported"] > PART // 10 and seen["undetermined"] > PART


def _forget(index: SQLiteBackend, rows: range, key: bytes) -> SQLiteBackend:
    """Lose *rows*, the last ones, and accept the log as it is, as its operator would."""
    with closing(sqlite3.connect("srv/metadata.sqlite3")) as database:
        database.executescript("DROP TRIGGER audit_no_update; DROP TRIGGER audit_no_delete;")
        database.execute("DELETE FROM audit WHERE sequence > ?", (rows.start,))
        database.commit()
    return SQLiteBackend("srv/metadata.sqlite3", audit_key=key,
                         reanchor_audit_head=index.audit_head())  # fmt: skip


def _write(history: histories.History) -> dict[str, histories.File]:
    """Put *history* on disk as the server would have."""
    key = LocalKeyProvider.from_env().derive_audit_key()
    index = SQLiteBackend("srv/metadata.sqlite3", audit_key=key)
    for number, row in enumerate(history.rows):
        if history.missing and number == history.missing.stop:
            index = _forget(index, history.missing, key)
        details = json.loads(row["details"])
        index.append(AuditEvent(f"e{number}", row["timestamp"], row["tenant"], "dev",
                                row["action"], row["outcome"], details))  # fmt: skip
    with index._connect() as database:
        rows = [(*ref, oid) for ref, oid in history.refs.items()]
        database.executemany("INSERT INTO refs(tenant,name,oid) VALUES(?,?,?)", rows)
    names = {}
    for file in history.files:
        tenant, ref, oid, second, policy, signer = file
        stamp = datetime.fromtimestamp(histories.EPOCH + second, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        document = build_vsa(tenant, ref, oid, ["L"], policy_uri=policy, time_verified=stamp)
        envelope = sign_statement(document, KEYS[signer])
        folder = "other" if file in history.misplaced else tenant
        directory_sink("vsa")(folder, envelope)
        body = compact_sorted_ascii(envelope)
        path = Path("vsa", folder, hashlib.sha256(body).hexdigest() + ".json")
        if file in history.damaged:
            path.write_bytes(body[:200])
        names[path.name] = file
    return names


@pytest.mark.parametrize("seed", range(6))
def test_the_command_reads_the_same_history_from_disk(seed, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("TINE_KMS_KEY", base64.b64encode(b"\x07" * 32).decode())
    monkeypatch.delenv("TINE_REMOTE_TENANT", raising=False)
    monkeypatch.chdir(tmp_path)
    found = (histories.simulate(seed * 1000 + n) for n in range(1000))
    wanted = [seed == 0, seed == 1, seed == 2]
    history = next(h for h in found if len(h.files) > 5
                   and [bool(h.damaged), bool(h.misplaced), bool(h.missing)] == wanted)  # fmt: skip
    names = _write(history)
    argv = ["repo", "serve", "--root", "srv", "check-vsas", "--vsa-dir", "vsa", "--json"]
    for name in history.keys:
        public = load_ed25519_private(KEYS[name]).public_key().public_bytes_raw()
        Path(name).write_text(public.hex(), encoding="utf-8")
        argv += ["--pubkey", name]
    try:
        cli.main(argv)
    except SystemExit:
        pass
    rows = json.loads(capsys.readouterr().out)["records"]
    states = {names[row["file"]]: (row["state"], row.get("reason", "")) for row in rows}
    expected = {file: (record.state, record.reason)
                for file, record in histories.evidence(history).items()}  # fmt: skip
    # The model does not say why a file is invalid.
    assert {file: why if why[0] != "invalid" else ("invalid", "")
            for file, why in states.items()} == expected  # fmt: skip
