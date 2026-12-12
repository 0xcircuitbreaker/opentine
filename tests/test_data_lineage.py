"""0.92: dataset taint sources, sticky derivations, the self-generated mark and its audit."""

from __future__ import annotations

import json

import pytest

from opentine import _data_lineage as dl
from opentine import _data_rules, cli
from opentine import schemas as _schemas
from opentine._data_fingerprint import describe, describe_file
from opentine._data_status import status
from opentine.repository import Repo
from opentine.repository._holds import HoldError, holds_path, read_holds, release
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.promote_helpers import fingerprint, key, write_key

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

AT = "2027-02-01T10:00:00Z"
SEEDS = {"curator": "c1" * 32, "auditor": "a1" * 32, "policy": "b1" * 32,
         "optimizer": "0f" * 32, "stranger": "5e" * 32}  # fmt: skip


def _items(n: int, tag: str = "gen") -> list[dict]:
    return [{"id": f"{tag}-{i}", "input": f"Question {tag} {i}?", "expected": f"Answer {i}"}
            for i in range(n)]  # fmt: skip


def _write(path, items, **dump) -> str:
    body = "".join(json.dumps(i, **dump) + "\n" for i in items)
    path.write_bytes(body.encode("utf-8"))
    return path.as_posix()


def _world(tmp_path, monkeypatch, extra=None):
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    roles = {r: [fingerprint(SEEDS[r])] for r in ("curator", "auditor", "policy", "optimizer")}
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path, extra=extra)
    return repo


def _run(repo) -> str:
    from opentine._containment_records import anchor

    return anchor(repo, "producer", "a generating run")


def _tine(capsys, *argv: str) -> tuple[int, dict]:
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else 1
    out = capsys.readouterr().out
    body = json.loads(out) if out.strip().startswith("{") else {}
    if body and "error" not in body:
        assert _schemas.validate_output(body) == [], body
    return code, body


def test_a_run_taint_sticks_through_subset_reencode_and_mix(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    cur = key(SEEDS["curator"])
    run = _run(repo)
    gen = describe(_items(30))
    dl.derive(repo, "generate", gen, cur, AT, producing_runs=[run])
    sub = describe(_items(30)[:10])
    dl.derive(repo, "subset", sub, cur, AT, inputs=[gen["digest"]])
    clean = describe(_items(10, "clean"))
    dl.derive(repo, "import", clean, cur, AT, source="https://data.example/clean")
    mix = describe(_items(30)[:10] + _items(10, "clean"))
    dl.derive(repo, "mix", mix, cur, AT, inputs=[sub["digest"], clean["digest"]])
    assert not status(repo, mix)["tainted"]
    dl.taint(repo, {"kind": "run", "id": run}, "the producer was poisoned", key("5e" * 32), AT)
    for described in (gen, sub, mix):
        assert status(repo, described)["tainted"], described["digest"]
    assert not status(repo, clean)["tainted"]  # a taint on the generator spares the clean input
    with pytest.raises(PermissionError):
        dl.taint(repo, {"kind": "run", "id": run}, "x", key(SEEDS["optimizer"]), AT)


def test_laundering_by_unrecorded_reencoding_keeps_taint_and_mark(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    cur = key(SEEDS["curator"])
    gen_items = _items(20)
    gen = describe(gen_items)
    dl.derive(repo, "generate", gen, cur, AT, producing_runs=[_run(repo)])
    dl.taint(repo, {"kind": "dataset", "digest": gen["digest"]}, "bad batch", cur, AT)
    renamed = [{"id": f"x{n}", "expected": i["expected"], "input": i["input"]}
               for n, i in enumerate(gen_items)]  # fmt: skip
    rerouted = [{"id": f"m{n}", "messages": [{"role": "user", "content": i["input"].upper()},
                 {"role": "assistant", "content": "  " + i["expected"] + "  "}]}
                for n, i in enumerate(gen_items[:3])]  # fmt: skip
    path = tmp_path / "laundered.jsonl"
    for laundered in (renamed, rerouted, rerouted + _items(5, "other")):
        _write(path, laundered, indent=None, separators=(",", ":"))
        found = status(repo, describe_file(path))
        assert found["provenance"] == "unknown"
        assert found["tainted"] and found["self_generated"]["marked"], laundered[0]
    unrelated = status(repo, describe(_items(5, "other")))
    assert not unrelated["tainted"] and not unrelated["self_generated"]["marked"]


def test_a_derivation_claiming_not_self_generated_does_not_clear_the_mark(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    cur = key(SEEDS["curator"])
    gen = describe(_items(12))
    dl.derive(repo, "generate", gen, cur, AT, producing_runs=[_run(repo)])
    out = dl.derive(repo, "reencode", describe(list(reversed(_items(12)))), cur, AT,
                    inputs=[gen["digest"]])  # fmt: skip
    assert out["claim"]["self_generated"] is True
    from opentine import _containment_records as records

    copy = describe([{**i, "id": "z" + i["id"]} for i in _items(12)])
    forged = {**out["claim"], "self_generated": False, "inputs": [], "output": copy["digest"],
              "fingerprints": copy["fingerprints"], "op": "import",
              "source": "https://elsewhere.example/"}  # fmt: skip
    target = records.anchor(repo, "dataset-derivation", "forged")
    records.record(repo, target, forged, key(SEEDS["optimizer"]), "dataset-record:forged")
    found = status(repo, copy)
    assert found["self_generated"]["marked"] and found["provenance"] == "recorded"


def test_external_source_taints_imports_and_holds_cannot_be_released(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    cur = key(SEEDS["curator"])
    imported = describe(_items(8, "web"))
    dl.derive(repo, "import", imported, cur, AT, source="https://Bench.Example/suite/")
    oid = dl.taint(repo, {"kind": "external", "uri": "https://bench.example/suite"},
                   "known poisoned benchmark", cur, AT)  # fmt: skip
    assert status(repo, imported)["tainted"]
    row = next(r for r in read_holds(holds_path(repo)) if r["oid"] == oid)
    with pytest.raises(HoldError):
        release(repo, row["target"])
    holds_path(repo).write_bytes(b"")  # a garbled holds file fails closed
    with pytest.raises(HoldError):
        status(repo, imported)
    holds_path(repo).unlink()  # a loop that deletes the holds file hides nothing
    assert status(repo, imported)["tainted"]


def _rule(repo, profile=None):
    return _data_rules.rules(repo.path, profile)


def test_self_generated_needs_an_audit_under_rsi_and_advises_otherwise(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    cur, aud = key(SEEDS["curator"]), key(SEEDS["auditor"])
    gen = describe(_items(40))
    dl.derive(repo, "generate", gen, cur, AT, producing_runs=[_run(repo)])
    found = status(repo, gen)
    soft = _data_rules.training(repo, found, _rule(repo))
    assert soft["refusals"] == []
    assert [a["code"] for a in soft["advisories"]] == ["advisory:dataset.self-generated-unaudited"]
    hard = _data_rules.training(repo, found, _rule(repo, "rsi"))
    assert [r["code"] for r in hard["refusals"]] == ["dataset.self-generated-unaudited"]
    with pytest.raises(PermissionError):
        dl.audit(repo, gen, key(SEEDS["optimizer"]), AT)
    dl.audit(repo, gen, key(SEEDS["stranger"]), AT)  # signs, but holds no auditor role
    assert _data_rules.training(repo, status(repo, gen), _rule(repo, "rsi"))["refusals"]
    passed = dl.audit(repo, gen, aud, AT)
    assert len(passed["claim"]["positions"]) == 20
    assert _data_rules.training(repo, status(repo, gen), _rule(repo, "rsi"))["refusals"] == []
    copy = describe([{**i, "id": "c" + i["id"]} for i in _items(40)])  # re-encoded: re-audit
    assert _data_rules.training(repo, status(repo, copy), _rule(repo, "rsi"))["refusals"]
    bad = dl.audit(repo, gen, aud, AT, rejected=[passed["claim"]["positions"][0]])
    assert bad["claim"]["verdict"] == "fail"
    codes = [r["code"] for r in _data_rules.training(repo, status(repo, gen), _rule(repo))[
        "refusals"]]  # fmt: skip
    assert codes == ["dataset.audit-failed"]


def test_a_forged_audit_sample_does_not_count(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    aud = key(SEEDS["auditor"])
    gen = describe(_items(40))
    dl.derive(repo, "generate", gen, key(SEEDS["curator"]), AT, producing_runs=[_run(repo)])
    from opentine import _containment_records as records

    reveal = dl.audit_reveal(aud, gen["digest"])
    claim = {"convention": dl.AUDIT, "dataset": gen["digest"], "count": 40, "reveal": reveal,
             "positions": list(range(20)), "rejected": [], "verdict": "pass",
             "auditor": fingerprint(SEEDS["auditor"]), "at": AT}  # fmt: skip
    records.record(repo, records.anchor(repo, "dataset-audit", "x"), claim, aud,
                   "dataset-record:audit:forged")  # fmt: skip
    rows = status(repo, gen)["audits"]
    assert [a["counts"] for a in rows] == [False]
    assert "seeded sample" in rows[0]["why"]


def test_a_pinned_data_rule_gates_and_a_broken_section_fails_closed(tmp_path, monkeypatch):
    repo = _world(
        tmp_path, monkeypatch, extra={"data": {"version": 1, "self_generated_audit": True}}
    )
    flags = {
        "self_generated_audit": True,
        "provenance": False,
        "probes": False,
        "cot_claim": False,
        "issue_disjoint": False,
        "upstream_provenance": False,
    }
    assert _rule(repo) == {**flags, "error": None, "pinned": flags}
    (repo.path / "trust-bundle.note").unlink()  # deleting the bundle drops no rule
    assert _rule(repo)["provenance"] is True and _rule(repo)["error"]
    assert _data_rules.section_of({"version": 2}) is None


def test_lineage_marks_every_descendant_of_a_variant_on_tainted_data(tmp_path, monkeypatch):
    import hashlib

    from opentine._data_variants import marked

    repo = _world(tmp_path, monkeypatch)
    data = describe(_items(5, "eval"))
    dl.taint(repo, {"kind": "dataset", "digest": data["digest"]}, "poisoned", key("5e" * 32), AT)
    files, ids = {}, []
    for n in range(1000):  # a tree: node n's parent is (n - 1) // 2
        vid = "sha256:" + hashlib.sha256(b"v%d" % n).hexdigest()
        ids.append(vid)
        evals = []
        if n == 1:
            ev = "sha256:" + "e" * 64
            files[f"evals/{'e' * 64}.jsonl"] = (json.dumps({"dataset": data["digest"]})
                                               + "\n").encode()  # fmt: skip
            evals = [{"eval": ev, "verdicts_sha256": "0" * 64}]
        claim = {"convention": "opentine.lineage.variant", "variant": vid,
                 "artifacts": {"prompt": "sha256:" + "1" * 64},
                 "parents": [ids[(n - 1) // 2]] if n else [], "evals": evals}  # fmt: skip
        files[f"variants/{vid[7:]}.json"] = json.dumps({"claim": claim}).encode()
    found = {r["variant"] for r in marked(repo, files) if r["tainted"]}
    subtree, frontier = set(), [1]
    while frontier:
        n = frontier.pop()
        subtree.add(ids[n])
        frontier += [c for c in (2 * n + 1, 2 * n + 2) if c < 1000]
    assert found == subtree and ids[0] not in found and ids[2] not in found


def test_cli_taint_derive_status_audit(tmp_path, monkeypatch, capsys):
    repo = _world(tmp_path, monkeypatch)
    keys = {n: write_key(tmp_path / f"{n}.key", s).as_posix() for n, s in SEEDS.items()}
    run = _run(repo)
    data = _write(tmp_path / "gen.jsonl", _items(25))
    r = ("--repo", repo.path.as_posix(), "--json")
    code, body = _tine(capsys, "dataset", "derive", data, "--op", "generate", "--from-run", run,
                       "--key", keys["curator"], "--at", AT, *r)  # fmt: skip
    assert code == 0 and body["self_generated"] is True
    code, body = _tine(capsys, "dataset", "status", data, "--for-training", *r)
    assert code == 0 and body["training"]["advisories"]
    code, body = _tine(capsys, "dataset", "audit", data, "--show-sample", "--key",
                       keys["auditor"], *r)  # fmt: skip
    assert code == 0 and body["record"] is None and len(body["positions"]) == 20
    code, body = _tine(capsys, "dataset", "audit", data, "--key", keys["auditor"], "--at", AT,
                       *r)  # fmt: skip
    assert code == 0 and body["verdict"] == "pass"
    code, body = _tine(capsys, "dataset", "taint", "--run", run, "--reason", "poisoned",
                       "--key", keys["policy"], "--at", AT, *r)  # fmt: skip
    assert code == 0 and body["source"] == {"kind": "run", "id": run}
    code, body = _tine(capsys, "dataset", "status", data, "--for-training", *r)
    assert code == 1 and [x["code"] for x in body["training"]["refusals"]] == ["dataset.tainted"]


def test_promote_training_data_check(tmp_path, monkeypatch):
    from opentine.promotion.data import training_findings

    repo = _world(tmp_path, monkeypatch)
    path = tmp_path / "train.jsonl"
    _write(path, _items(25))
    dl.derive(repo, "generate", describe_file(path), key(SEEDS["curator"]), AT,
              producing_runs=[_run(repo)])  # fmt: skip
    refused, advised = training_findings({}, repo.path, [path])
    assert refused == [] and [a["code"] for a in advised] == [
        "advisory:promote.dataset.self-generated-unaudited",
        "advisory:promote.dataset.cot-claim-missing"]  # fmt: skip
    refused, _ = training_findings({"profile": "rsi"}, repo.path, [path])
    assert [r["code"] for r in refused] == ["promote.dataset.self-generated-unaudited",
                                            "promote.dataset.cot-claim-missing"]  # fmt: skip
    dl.taint(repo, {"kind": "dataset", "digest": describe_file(path)["digest"]}, "bad",
             key(SEEDS["curator"]), AT)  # fmt: skip
    refused, _ = training_findings({}, repo.path, [path])
    assert [r["code"] for r in refused] == ["promote.dataset.tainted"]
