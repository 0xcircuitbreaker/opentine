"""0.98: ``tine lineage import --from NAME`` maps a program DB to variant and selection
records, rejects included, and never contradicts a signed checkpoint snapshot."""

from __future__ import annotations

import pytest

from opentine._evolve_adapters import program_db
from opentine._evolve_db import variants
from opentine._lineage import read_folder
from opentine._lineage_selection import opened
from tests.evolve_helpers import ARCHIVES, members, signed, world, write_tree
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def _files(root) -> dict[str, bytes]:
    return read_folder(root / ".tine" / "lineage")


@pytest.mark.parametrize("name", sorted(ARCHIVES))
def test_every_program_becomes_a_variant_and_rejects_enter_selection_records(
    name, tmp_path, monkeypatch, capsys
):
    root = world(tmp_path, monkeypatch)
    code, body = signed(capsys, "import", name, ARCHIVES[name], "curator")
    assert code == 0 and body["programs"] == 5 and body["rejected"] >= 1
    db = program_db(name, ARCHIVES[name])
    ids = variants(db)
    assert sorted(body["variants"]) == sorted(ids.values())
    records = opened(_files(root))
    assert sorted(r["id"] for r in records) == sorted(body["selections"])
    candidates = [c for r in records for c in r["claim"]["candidates"]]
    assert len(candidates) == len(db["programs"])  # the candidate count is the DB's
    rejected = {c["variant"]: c["reason"] for c in candidates if c["verdict"] == "rejected"}
    assert rejected == {ids[p["id"]]: p["reason"] for p in db["programs"]
                        if p["status"] == "rejected"}  # fmt: skip
    files = _files(root)
    for program in db["programs"]:  # parent programs are parent variants
        variant = ids[program["id"]]
        from opentine._lineage import loads

        claim = loads(files[f"variants/{variant[7:]}.json"])["claim"]
        assert claim["parents"] == [ids[p] for p in program["parents"]]


def test_a_re_import_of_the_same_checkpoint_adds_nothing(tmp_path, monkeypatch, capsys):
    root = world(tmp_path, monkeypatch)
    first = signed(capsys, "import", "openevolve", ARCHIVES["openevolve"], "curator")[1]
    before = sorted(_files(root))
    code, again = signed(capsys, "import", "openevolve", ARCHIVES["openevolve"], "curator")
    assert code == 0 and again["variants"] == first["variants"]
    assert again["selections"] == first["selections"] and sorted(_files(root)) == before


def test_an_import_that_contradicts_the_signed_snapshot_writes_nothing(
    tmp_path, monkeypatch, capsys
):
    root = world(tmp_path, monkeypatch)
    assert signed(capsys, "snapshot", "openevolve", ARCHIVES["openevolve"])[0] == 0
    files = members("openevolve")
    del files["checkpoint_12/programs/p4.json"]  # the reject is dropped before the import
    dropped = write_tree(tmp_path / "dropped", files)
    code, body = signed(capsys, "import", "openevolve", dropped, "curator")
    assert code != 0 and "resume.program-removed p4" in str(body)
    assert _files(root) == {}
    files = members("openevolve")  # a re-import with an edited score
    files["checkpoint_12/programs/p3.json"] = files["checkpoint_12/programs/p3.json"].replace(
        b"0.72", b"0.99"
    )
    code, body = signed(capsys, "import", "openevolve", write_tree(tmp_path / "e", files),
                        "curator")  # fmt: skip
    assert code != 0 and "resume.score-altered p3" in str(body) and _files(root) == {}
    code, body = signed(capsys, "import", "openevolve", ARCHIVES["openevolve"], "curator")
    assert code == 0 and body["snapshot"]  # the signed checkpoint itself imports


def test_a_pinned_optimizer_key_may_not_import(tmp_path, monkeypatch, capsys):
    root = world(tmp_path, monkeypatch)
    code, body = signed(capsys, "import", "dgm", ARCHIVES["dgm"], "optimizer")
    assert code != 0 and "optimizer key" in str(body) and _files(root) == {}
