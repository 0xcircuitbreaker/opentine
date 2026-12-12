"""0.95: SLSA provenance v1 for runs and variants, signed by a pinned runner key."""

from __future__ import annotations

import json

import pytest

from opentine import _lineage
from opentine import _slsa_provenance as slsa
from opentine import schemas as _schemas
from opentine._export_dsse import ExportError
from tests.exports_helpers import (
    AT,
    SEEDS,
    an_eval,
    key,
    resign,
    run_file,
    statement_of,
    tamper,
    tine,
    world,
)
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import RUN_A, RUN_B, fingerprint

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
RUNNER = fingerprint(SEEDS["runner"])


def _export(capsys, *extra: str) -> tuple[int, str, str]:
    return tine(capsys, "exports", "slsa", "run.tine", "--repo", "r", *extra)


def test_run_provenance_names_the_pinned_runner_and_every_judged_input(
    tmp_path, monkeypatch, capsys
):
    world(tmp_path, monkeypatch)
    run_file(tmp_path, parent="base-run")
    an_eval(tmp_path / "ev", "run")
    (tmp_path / "harness.json").write_bytes(b'{"tools": ["bash"]}\n')
    flags = ("--key", "runner.key", "--eval", "ev", "--harness-manifest", "harness.json")
    code, out, err = _export(capsys, *flags)
    assert code == 0, err
    statement = statement_of(out)
    assert statement["predicateType"] == slsa.PREDICATE
    predicate = statement["predicate"]
    assert predicate["runDetails"]["builder"]["id"] == slsa.builder_id(RUNNER)
    names = {d["name"] for d in predicate["buildDefinition"]["resolvedDependencies"]}
    assert {"eval", "dataset", "grader", "harness", "parent"} <= names
    datasets = [d for d in predicate["buildDefinition"]["resolvedDependencies"]
                if d["name"] == "dataset"]  # fmt: skip
    assert datasets and all(len(d["digest"]["sha256"]) == 64 for d in datasets)
    # stdout is the envelope line, byte for byte what --output writes
    code, _out, err = _export(capsys, *flags, "--output", "p.intoto.jsonl")
    assert code == 0, err
    assert (tmp_path / "p.intoto.jsonl").read_bytes() == out.encode("utf-8")
    code, out, err = _export(capsys, "--verify", "p.intoto.jsonl", "--eval", "ev",
                             "--harness-manifest", "harness.json", "--json")  # fmt: skip
    assert code == 0, err
    document = json.loads(out)
    assert document["verified"] is True and document["signer"] == RUNNER
    assert _schemas.validate_output(document) == []


def test_only_a_pinned_non_optimizer_runner_key_is_a_builder(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    run_file(tmp_path)
    for name, code in (("optimizer", "slsa.builder-optimizer"),
                       ("scorer", "slsa.builder-unpinned"),
                       ("stranger", "slsa.builder-unpinned")):  # fmt: skip
        status, out, err = _export(capsys, "--key", f"{name}.key", "--json")
        assert status == 1 and json.loads(out)["reason"] == code, (name, err)


def test_unpinned_roles_never_make_a_builder(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch, pin=False)  # only the unsigned key-roles.toml
    run_file(tmp_path)
    status, out, _err = _export(capsys, "--key", "runner.key", "--json")
    assert status == 1 and json.loads(out)["reason"] == "slsa.builder-unpinned"


def test_a_failing_or_forged_eval_is_never_exported(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    run_file(tmp_path)
    folder = an_eval(tmp_path / "ev", "run")
    lines = (folder / "verdicts.jsonl").read_bytes().split(b"\n")
    row = json.loads(lines[0])
    row["score"], row["passed"] = "0", False  # edited after signing
    lines[0] = json.dumps(row).encode()
    (folder / "verdicts.jsonl").write_bytes(b"\n".join(lines))
    status, out, _err = _export(capsys, "--key", "runner.key", "--eval", "ev", "--json")
    assert status == 1 and json.loads(out)["reason"] == "slsa.eval-unverified"


def test_verify_refuses_substitution_and_forgery(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    run_file(tmp_path)
    an_eval(tmp_path / "ev", "run")
    an_eval(tmp_path / "other", "run", passing=lambda i: i % 2 == 0)
    code, out, err = _export(capsys, "--key", "runner.key", "--eval", "ev")
    assert code == 0, err
    good = out.encode("utf-8")
    statement = statement_of(good)

    def check(raw: bytes, *flags: str) -> str:
        (tmp_path / "x.jsonl").write_bytes(raw)
        status, text, _ = _export(capsys, "--verify", "x.jsonl", *flags, "--json")
        assert status != 0
        return json.loads(text)["reason"]

    # a different eval substituted for the one the provenance names
    assert check(good, "--eval", "other") == "export.mismatch"
    # an edited payload under the original signature
    edited = json.loads(json.dumps(statement))
    edited["predicate"]["buildDefinition"]["resolvedDependencies"] = []
    assert check(tamper(good, edited), "--eval", "ev") == "export.bad-signature"
    # the same statement re-signed by a stranger or the optimizer
    assert check(resign(statement, key("stranger")), "--eval", "ev") == "slsa.builder-mismatch"
    assert check(resign(statement, key("optimizer")), "--eval", "ev") == "slsa.builder-mismatch"
    # another pinned runner signs, but builder.id still names the first: signer is unbound
    assert check(resign(statement, key("runner2")), "--eval", "ev") == "slsa.builder-mismatch"
    # an optimizer forges a whole statement naming itself as builder
    forged = slsa.statement("run", statement["subject"][0], {"run": "run"}, [],
                            fingerprint(SEEDS["optimizer"]), "run")  # fmt: skip
    assert check(resign(forged, key("optimizer"))) == "slsa.builder-optimizer"


def _variant(tmp_path):
    folder = tmp_path / "r" / ".tine" / "lineage"
    ev = an_eval(tmp_path / "ev", RUN_A)
    tree = {"code_tree": "sha256:" + "1" * 64}
    parent = _lineage.record(key("scorer"), run=RUN_B, artifacts=tree, store=folder, at=AT)
    tree = {"code_tree": "sha256:" + "2" * 64}
    child = _lineage.record(key("scorer"), run=RUN_A, artifacts=tree, store=folder,
                            parents=[parent["variant"]], evals=[ev], at=AT)  # fmt: skip
    return folder, parent["variant"], child["variant"]


def test_variant_provenance_lists_parents_evals_and_datasets(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    folder, parent, child = _variant(tmp_path)
    code, out, err = tine(capsys, "export", "slsa", child, "--repo", "r", "--key", "runner.key",
                          "--output", "v.jsonl", "--json")  # fmt: skip
    assert code == 0, err
    assert _schemas.validate_output(json.loads(out)) == []
    statement = statement_of((tmp_path / "v.jsonl").read_bytes())
    assert statement["subject"][0] == {"name": child, "digest": {"sha256": child[7:]}}
    deps = statement["predicate"]["buildDefinition"]["resolvedDependencies"]
    assert {"uri": f"variant:{parent}", "name": "parent", "digest": {"sha256": parent[7:]}} in deps
    assert {d["name"] for d in deps} >= {"eval", "dataset", "grader", "mutation", "artifact"}
    code, _out, err = tine(capsys, "exports", "slsa", child, "--repo", "r", "--verify",
                           "v.jsonl")  # fmt: skip
    assert code == 0, err
    # a substituted verdicts file in the lineage folder: refused, never re-exported
    stored = next((folder / "evals").glob("*.jsonl"))
    stored.write_bytes(stored.read_bytes().replace(b'"passed":true', b'"passed":false', 1) + b"\n")
    code, out, _err = tine(capsys, "exports", "slsa", child, "--repo", "r", "--verify",
                           "v.jsonl", "--json")  # fmt: skip
    assert code != 0 and json.loads(out)["reason"] == "slsa.evidence-mismatch"


def test_an_unsigned_or_unknown_variant_is_refused(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch)
    folder, _parent, child = _variant(tmp_path)
    try:
        slsa.variant_statement("sha256:" + "f" * 64, folder, RUNNER, repo=repo)
    except ExportError as exc:
        assert exc.code == "slsa.variant-unknown"
    else:  # pragma: no cover
        raise AssertionError("an unknown variant exported")
    record = folder / "variants" / f"{child[7:]}.json"
    doc = json.loads(record.read_bytes())
    doc["claim"]["selector"] = "forged"
    record.write_bytes(json.dumps(doc).encode("utf-8"))
    try:
        slsa.variant_statement(child, folder, RUNNER, repo=repo)
    except ExportError as exc:
        assert exc.code == "slsa.variant-unsigned"
    else:  # pragma: no cover
        raise AssertionError("an edited record exported")


def test_the_statement_is_recomputable_and_has_no_clock(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch)
    path = run_file(tmp_path)
    one = slsa.run_statement(path, RUNNER, repo=repo)
    two = slsa.run_statement(path, RUNNER, repo=repo)
    assert one == two and "startedOn" not in json.dumps(one)
