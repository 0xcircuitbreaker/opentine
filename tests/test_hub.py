"""0.99: the hub lists only what was listed, and refuses what may not be shown."""

from __future__ import annotations

import json

import pytest

from opentine import _hub_index, _hub_records
from opentine import schemas as _schemas
from tests.hub_helpers import a_run, build_index, fpr, hub, list_run, node
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def test_a_listed_run_is_indexed_and_searchable(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    repo = node(tmp_path, "a")
    run = a_run(repo)
    code, body = list_run(capsys, repo, run)
    assert code == 0, body
    assert body["signer"] == fpr("pub") and body["digest"].startswith("sha256:")
    assert _schemas.validate_output(body) == []
    code, body = build_index(capsys, repo, out=tmp_path / "index.json")
    assert code == 0 and body["entries"] == 1 and _schemas.validate_output(body) == []
    index = _hub_index.load(tmp_path / "index.json")
    (entry,) = index["entries"]
    assert entry["item"] == run and entry["publisher"] == fpr("pub") and entry["reports"] == 0
    code, body = hub(capsys, "search", "PARSER", "--index", str(tmp_path / "index.json"))
    assert code == 0 and [e["item"] for e in body["entries"]] == [run]
    assert _schemas.validate_output(body) == []
    code, body = hub(capsys, "search", "nothing-like-it", "--index", str(tmp_path / "index.json"))
    assert code == 0 and body["entries"] == []


def test_private_by_default_nothing_unlisted_leaks(tmp_path, monkeypatch, capsys):
    """Leak adversary: unlisted runs, other attestations, private projects, secrets in titles."""
    monkeypatch.chdir(tmp_path)
    public = node(tmp_path, "a")
    secret = node(tmp_path, "b", private=True)
    hidden = a_run(public, "an unlisted private run")
    private_run = a_run(secret, "a run in a private project")
    code, body = list_run(capsys, secret, private_run)
    assert code == 1 and body["reason"] == "hub.private"
    code, body = hub(
        capsys,
        "list",
        hidden,
        "--kind",
        "run",
        "--title",
        "token sk-ant-api03-" + "A" * 40,
        "--key",
        "pub.key",
        "--repo",
        "a",
    )
    assert code == 1 and body["reason"] == "hub.redaction"
    code, body = list_run(capsys, public, "run:sha256:" + "0" * 64)
    assert code == 1 and body["reason"] == "hub.no-item"  # never list what is not here
    # a feed full of attestations that are not listings, plus raw run text
    from opentine.repository._attest import attest
    from tests.exports_helpers import key

    oid = attest(
        public,
        hidden,
        {"convention": "opentine.hub.listingX", "item": hidden},
        signer=fpr("pub"),
        key=key("runner"),
        algorithm="ed25519",
    )
    noise = tmp_path / "noise.json"
    noise.write_bytes(
        json.dumps(
            {"entries": [public.get(oid).payload(), {"prompt": "an unlisted private run"}]}
        ).encode()
    )
    for repo in (public, secret):
        code, body = build_index(
            capsys, repo, noise, out=tmp_path / f"{repo.path.parent.name}.json"
        )
        assert code == 0 and body["entries"] == 0
        raw = (tmp_path / f"{repo.path.parent.name}.json").read_bytes()
        assert hidden.encode() not in raw and private_run.encode() not in raw
        assert b"private" not in raw


def test_listing_refuses_unpinned_and_optimizer_keys(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    repo = node(tmp_path, "a", publishers=("pub", "optimizer"))
    run = a_run(repo)
    for name in ("anyone", "optimizer"):
        code, body = list_run(capsys, repo, run, name)
        assert code == 1 and body["reason"] == "hub.untrusted", name


def test_index_fails_closed_without_a_pinned_publisher(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    repo = node(tmp_path, "a", publishers=())
    code, body = build_index(capsys, repo)
    assert code == 1 and body["reason"] == "hub.unpinned"


def test_well_formed_refuses_open_claims():
    good = {
        "convention": _hub_records.LISTING,
        "kind": "run",
        "item": "run:sha256:" + "a" * 64,
        "digest": "sha256:" + "a" * 64,
        "title": "t",
        "tags": [],
        "visibility": "public",
    }
    assert _hub_records.well_formed(good) is None
    assert _hub_records.well_formed({**good, "visibility": "private"})
    assert _hub_records.well_formed({**good, "extra": "smuggled text"})
    assert _hub_records.well_formed({**good, "tags": ["b", "a"]})
    assert _hub_records.well_formed({**good, "title": "line\nbreak"})


def test_an_eval_is_listed_only_when_its_verdicts_verify(tmp_path, monkeypatch, capsys):
    from tests.exports_helpers import an_eval
    from tests.promote_helpers import RUN_A

    monkeypatch.chdir(tmp_path)
    node(tmp_path, "a")
    folder = an_eval(tmp_path / "ev", RUN_A)
    args = ("--kind", "eval", "--eval", "ev", "--title", "Main eval", "--key", "pub.key")
    code, body = hub(capsys, "list", "-", *args, "--repo", "a")
    assert code == 0 and body["item"].startswith("sha256:"), body
    lines = (folder / "verdicts.jsonl").read_bytes().split(b"\n")
    lines[0] = lines[0].replace(b'"passed": true', b'"passed": false')
    (folder / "verdicts.jsonl").write_bytes(b"\n".join(lines))
    code, body = hub(capsys, "list", "-", *args, "--repo", "a")
    assert code == 1 and body["reason"] == "hub.no-item"
