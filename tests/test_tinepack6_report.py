"""0.99.15: a TINEPACK6 says which section HEC coded, and when the cap sent it plain.

The writer never tries all-HEC when the objects exceed the 64 MiB HEC section
cap (``SERVE_MAX_OUTPUT``); it sends them as plain zstd, with no format change
and no error. ``_pack6_build.describe`` reads that from the pack (header and
HEC1 head only) so a bench, a bundle report or a doc never reads a plain
pack's size as a HEC ratio.
"""

from __future__ import annotations

import json
import os
import random

import pytest

from opentine import _codec
from opentine.repository import _pack6, _pack6_build
from opentine.repository.pack import inspect_pack
from tests.test_tinepack5 import _repo

pytestmark = pytest.mark.skipif(not _codec.available("zstd"), reason="TINEPACK6 needs zstd")


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "home" / ".config"))
    monkeypatch.setenv("OPENTINE_AUTO_PACK", "off")
    monkeypatch.delenv(_pack6.OPT_IN_ENV, raising=False)


def _objects(repo):
    return inspect_pack(repo.pack())[1]


def test_a_text_pack_is_all_hec_with_no_fallback(tmp_path):
    objects = _objects(_repo(tmp_path, runs=2))
    got = _pack6_build.describe(_pack6_build.build(objects, []))
    total = sum(len(raw) for _, raw in objects)
    assert got == {
        "fallback": None,
        "format": "TINEPACK6",
        "hec_object_bytes": total,  # stored size: type line, newline and body
        "hec_objects": len(objects),
        "plain_object_bytes": 0,
        "section": "hec",
    }


def test_binary_blobs_ride_plain_in_a_split_pack(tmp_path):
    repo = _repo(tmp_path, runs=2)
    rng = random.Random(81)
    for index in range(3):
        repo.put("blob", bytes(rng.randrange(256) for _ in range(20_000)), redact=False)
        repo.put("blob", b"TINEAES6" + os.urandom(2_000) + b"%d" % index, redact=False)
    objects = _objects(repo)
    pack = _pack6_build.candidates(objects, [])["split"]
    got = _pack6_build.describe(pack)
    plain = [raw for _, raw in objects if _pack6_build.opaque(raw)]
    assert got["section"] == "split" and got["fallback"] is None
    assert got["plain_object_bytes"] == sum(map(len, plain))
    assert got["hec_objects"] == len(objects) - len(plain)
    assert got["hec_object_bytes"] + got["plain_object_bytes"] == sum(len(r) for _, r in objects)


def _split_objects(tmp_path):
    repo = _repo(tmp_path, runs=2)
    rng = random.Random(15)
    for _ in range(3):
        repo.put("blob", bytes(rng.randrange(256) for _ in range(20_000)), redact=False)
    return _objects(repo)


def test_a_split_pack_over_the_cap_says_all_hec_was_not_tried(tmp_path, monkeypatch):
    """The cap is on stored rows (type line + body): a split pack just over it is a fallback."""
    objects = _split_objects(tmp_path)
    total = sum(len(raw) for _, raw in objects)
    monkeypatch.setattr(_pack6_build, "SERVE_MAX_OUTPUT", total - 1)
    found = _pack6_build.candidates(objects, [])
    assert set(found) == {"plain", "split"}  # all-HEC was never tried
    got = _pack6_build.describe(found["split"])
    assert got["section"] == "split" and "HEC section cap" in got["fallback"]
    assert got["hec_object_bytes"] + got["plain_object_bytes"] == total


def test_a_split_pack_at_the_cap_is_no_fallback(tmp_path, monkeypatch):
    objects = _split_objects(tmp_path)
    monkeypatch.setattr(_pack6_build, "SERVE_MAX_OUTPUT", sum(len(raw) for _, raw in objects))
    found = _pack6_build.candidates(objects, [])
    assert set(found) == {"hec", "plain", "split"}
    assert _pack6_build.describe(found["split"])["fallback"] is None


def test_over_the_hec_cap_the_pack_is_plain_and_says_so(tmp_path, monkeypatch):
    objects = _objects(_repo(tmp_path, runs=2))
    total = sum(len(raw) for _, raw in objects)
    monkeypatch.setattr(_pack6_build, "SERVE_MAX_OUTPUT", total - 1)
    found = _pack6_build.candidates(objects, [])
    assert set(found) == {"plain"}  # all-HEC was never tried
    got = _pack6_build.describe(_pack6_build.build(objects, []))
    assert got["section"] == "plain" and got["hec_objects"] == 0
    assert got["plain_object_bytes"] == total and "HEC section cap" in got["fallback"]
    assert inspect_pack(_pack6_build.build(objects, []))[1] == sorted(objects)


def test_bundle_create_reports_the_section(tmp_path, capsys):
    from opentine.cli import main

    repo = _repo(tmp_path, runs=1)
    out = tmp_path / "b.tbundle"
    args = ["bundle", "create", str(out), "--all", "--pack-format", "TINEPACK6"]
    assert main([*args, "--repo", str(repo.path.parent)]) in (0, None)
    report = json.loads(capsys.readouterr().out)
    assert report["pack"]["format"] == "TINEPACK6" and report["pack"]["section"] == "hec"
    assert report["pack"]["fallback"] is None
