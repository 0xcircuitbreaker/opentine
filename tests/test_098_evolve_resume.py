"""0.98: signed program-DB checkpoint snapshots and ``tine lineage resume-check``."""

from __future__ import annotations

import json
import sqlite3

import pytest

from opentine._evolve_adapters import program_db
from tests.evolve_helpers import ARCHIVES, SEEDS, lineage, members, signed, world, write_tree
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import key

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

OE = "checkpoint_12/programs/"


def _tree(tmp_path, name, files, label="edited"):
    return write_tree(tmp_path / label, files)


def _shinka_edit(tmp_path, sql: str) -> dict[str, bytes]:
    path = tmp_path / "edit.sqlite"
    path.write_bytes(members("shinka")["results/evolution_db.sqlite"])
    conn = sqlite3.connect(path)
    conn.execute(sql)
    conn.commit()
    conn.close()
    return {"results/evolution_db.sqlite": path.read_bytes()}


def _score_edit(tmp_path, name: str) -> dict[str, bytes]:
    files = members(name)
    if name == "openevolve":
        files[OE + "p4.json"] = files[OE + "p4.json"].replace(b"0.05", b"0.95")
    elif name == "dgm":
        files["output_dgm/c3/metadata.json"] = files["output_dgm/c3/metadata.json"].replace(
            b"0.4", b"0.9"
        )
    else:
        files = _shinka_edit(tmp_path, "UPDATE programs SET combined_score = 0.99 WHERE id='s2'")
    return files


def _codes(body: dict) -> set[str]:
    return {f["code"] for f in body["findings"]}


@pytest.mark.parametrize("name", sorted(ARCHIVES))
def test_a_signed_checkpoint_resumes_and_an_edited_score_is_refused(
    name, tmp_path, monkeypatch, capsys
):
    world(tmp_path, monkeypatch)
    code, snap = signed(capsys, "snapshot", name, ARCHIVES[name])
    assert code == 0 and snap["signer"] and snap["programs"] == 5
    code, body = lineage(capsys, "resume-check", name, ARCHIVES[name])
    assert code == 0 and body["ok"] and body["snapshot"] == snap["snapshot"]
    edited = _tree(tmp_path, name, _score_edit(tmp_path, name))
    code, body = lineage(capsys, "resume-check", name, edited)
    assert code == 1 and not body["ok"] and _codes(body) == {"resume.score-altered"}


def test_parent_island_added_and_removed_programs_are_each_named(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    assert signed(capsys, "snapshot", "openevolve", ARCHIVES["openevolve"])[0] == 0
    files = members("openevolve")
    files[OE + "p3.json"] = files[OE + "p3.json"].replace(
        b'"parent_id": "p1"', b'"parent_id": "p0"'
    )
    meta = json.loads(files["checkpoint_12/metadata.json"])
    meta["islands"] = [["p0", "p1", "p3"], ["p2", "p4"]]  # p4 moved onto island 1
    files["checkpoint_12/metadata.json"] = json.dumps(meta).encode()
    new = json.loads(files[OE + "p0.json"])
    files[OE + "p9.json"] = json.dumps({**new, "id": "p9", "code": "pass\n"}).encode()
    del files[OE + "p2.json"]
    meta["islands"] = [["p0", "p1", "p3"], ["p4"]]
    files["checkpoint_12/metadata.json"] = json.dumps(meta).encode()
    code, body = lineage(capsys, "resume-check", "openevolve", _tree(tmp_path, "oe", files))
    assert code == 1
    got = {(f["code"], f["program"]) for f in body["findings"]}
    assert got == {("resume.parent-altered", "p3"), ("resume.island-altered", "p4"),
                   ("resume.status-altered", "p4"), ("resume.program-added", "p9"),
                   ("resume.program-removed", "p2")}  # fmt: skip


def test_no_snapshot_fails_closed(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    code, body = lineage(capsys, "resume-check", "dgm", ARCHIVES["dgm"])
    assert code == 1 and _codes(body) == {"resume.snapshot-missing"}


def test_an_optimizer_or_unpinned_key_may_not_sign_a_snapshot(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    for who, why in (("optimizer", "optimizer key"), ("stranger", "not a pinned runner key")):
        code, body = signed(capsys, "snapshot", "shinka", ARCHIVES["shinka"], who)
        assert code != 0 and why in json.dumps(body)
    assert not (tmp_path / "r" / ".tine" / "lineage" / "checkpoints").exists()


def test_unpinned_roles_grant_no_snapshot_signer(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch, pin=False)
    code, _ = signed(capsys, "snapshot", "shinka", ARCHIVES["shinka"], "runner")
    assert code != 0


def _forge(private, db: dict, folder) -> None:
    """A snapshot record written straight to the folder, past the CLI's role check."""
    from opentine._evolve_db import db_sha256
    from opentine._promote import _who
    from opentine.attest_signing import sign_attestation

    claim = {"convention": "opentine.lineage.checkpoint", "run": "run:sha256:" + "ab" * 32,
             "db_sha256": db_sha256(db), "db": db}  # fmt: skip
    payload = {"claim": claim, "evidence_ids": [], "signer": _who(private),
               "target_id": claim["run"]}  # fmt: skip
    doc = {**payload, "signature": sign_attestation(payload, private, algorithm="ed25519")}
    (folder / "checkpoints" / f"{claim['db_sha256']}.json").write_bytes(json.dumps(doc).encode())


def test_a_forged_whole_checkpoint_with_its_own_snapshot_is_refused(tmp_path, monkeypatch, capsys):
    root = world(tmp_path, monkeypatch)
    assert signed(capsys, "snapshot", "openevolve", ARCHIVES["openevolve"])[0] == 0
    forged = _tree(tmp_path, "openevolve", _score_edit(tmp_path, "openevolve"))
    db = program_db("openevolve", forged)
    folder = root / ".tine" / "lineage"
    real = sorted((folder / "checkpoints").glob("*.json"))
    for who in ("stranger", "optimizer"):
        _forge(key(SEEDS[who]), db, folder)
        code, body = lineage(capsys, "resume-check", "openevolve", forged)
        assert code == 1 and "resume.snapshot-untrusted" in _codes(body)
        assert "resume.score-altered" in _codes(body)  # the trusted one still disagrees
        (folder / "checkpoints" / f"{body['db_sha256']}.json").unlink()
    real[0].unlink()  # a loop deletes the real snapshot as well: still refused
    _forge(key(SEEDS["optimizer"]), db, folder)
    code, body = lineage(capsys, "resume-check", "openevolve", forged)
    assert code == 1 and _codes(body) == {"resume.snapshot-untrusted", "resume.snapshot-missing"}


def test_a_snapshot_whose_signer_field_names_another_key_is_untrusted(
    tmp_path, monkeypatch, capsys
):
    root = world(tmp_path, monkeypatch)
    assert signed(capsys, "snapshot", "dgm", ARCHIVES["dgm"])[0] == 0
    path = next((root / ".tine" / "lineage" / "checkpoints").glob("*.json"))
    doc = json.loads(path.read_bytes())
    doc["claim"]["db"]["programs"][0]["scores"]["accuracy_score"] = "0.99"
    path.write_bytes(json.dumps(doc).encode())  # an edited snapshot no longer verifies
    code, body = lineage(capsys, "resume-check", "dgm", ARCHIVES["dgm"])
    assert code == 1 and _codes(body) >= {"resume.snapshot-untrusted", "resume.snapshot-missing"}
