"""0.95 review: substitution and forgery holes in the standard exports, each pinned shut."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from opentine import _intoto_results as results
from opentine import _lineage
from opentine import _slsa_provenance as slsa
from opentine._export_dsse import ExportError, open_envelope
from opentine._graph_serde import verify_integrity
from opentine._upstream_verify import check
from opentine.intoto import PAYLOAD_TYPE, STATEMENT_TYPE, pae
from opentine.promotion import _decision
from tests.exports_helpers import SEEDS, an_eval, key, run_file, statement_of, tine, world
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import AT, RUN_A, RUN_B, fingerprint, make_eval

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
RUNNER = fingerprint(SEEDS["runner"])
UPSTREAM = ec.derive_private_key(0x5EED, ec.SECP256R1())
BUILDER = "https://ci.example/builders/generic@v2"
REPO = "https://git.example/acme/grader"
DIGEST = "d" * 64


def _code(call) -> str:
    try:
        call()
    except ExportError as exc:
        return exc.code
    return "accepted"


def _policy() -> dict:
    pem = UPSTREAM.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return {"version": 1, "builder_ids": [BUILDER], "source_repos": [REPO],
            "trusted_keys": [pem.decode("ascii")]}  # fmt: skip


def _signed(body: bytes, payload_type: str = PAYLOAD_TYPE) -> bytes:
    sig = UPSTREAM.sign(pae(payload_type, body), ec.ECDSA(hashes.SHA256()))
    envelope = {
        "payloadType": payload_type,
        "payload": base64.b64encode(body).decode("ascii"),
        "signatures": [{"keyid": "", "sig": base64.b64encode(sig).decode("ascii")}],
    }
    return json.dumps(envelope).encode("utf-8")


def _statement(external: dict, deps: list) -> dict:
    return {"_type": STATEMENT_TYPE, "subject": [{"name": "g", "digest": {"sha256": DIGEST}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"buildDefinition": {"buildType": "x", "externalParameters": external,
                                              "resolvedDependencies": deps},
                          "runDetails": {"builder": {"id": BUILDER}}}}  # fmt: skip


def test_a_trusted_repo_named_only_as_a_dependency_is_not_the_source():
    evil = {"workflow": {"repository": "https://git.example/evil/fork"}}
    body = json.dumps(_statement(evil, [{"uri": f"git+{REPO}@v1"}])).encode("utf-8")
    assert _code(lambda: check(_signed(body), _policy(), DIGEST)) == "upstream.source-repo"
    good = json.dumps(_statement({"workflow": {"repository": REPO}}, [])).encode("utf-8")
    assert check(_signed(good), _policy(), DIGEST)["source_repo"] == "git.example/acme/grader"


def test_a_duplicate_key_or_foreign_payload_type_in_upstream_provenance_is_malformed():
    good = json.dumps(_statement({"workflow": {"repository": REPO}}, []))
    # a second "predicateType" a last-wins reader would see differently
    dup = good[:-1] + ', "predicateType": "https://example/other"}'
    assert _code(lambda: check(_signed(dup.encode()), _policy(), DIGEST)) == "upstream.malformed"
    other = _signed(good.encode(), "text/plain")
    assert _code(lambda: check(other, _policy(), DIGEST)) == "upstream.malformed"


def test_a_duplicate_key_in_an_opentine_export_payload_is_malformed():
    from opentine.intoto import sign_statement

    envelope = sign_statement({"_type": STATEMENT_TYPE, "predicateType": slsa.PREDICATE,
                               "subject": [], "predicate": {}}, key("runner"))  # fmt: skip
    body = base64.b64decode(envelope["payload"]).decode("utf-8")
    body = body[:-1] + ',"predicate":{"forged":true}}'
    sig = key("runner").sign(pae(PAYLOAD_TYPE, body.encode()))
    envelope["payload"] = base64.b64encode(body.encode()).decode("ascii")
    envelope["signatures"][0]["sig"] = base64.b64encode(sig).decode("ascii")
    assert _code(lambda: open_envelope(envelope, (slsa.PREDICATE,))) == "export.malformed"


def test_test_result_never_passes_on_optimizer_signed_or_duplicated_verdicts(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch)
    from opentine._lineage_trust import load_trust

    trust = load_trust(repo.path)
    forged = make_eval(tmp_path / "self", RUN_A, lambda i: True, n=3, signer=SEEDS["optimizer"])
    found = results.test_result(forged, RUNNER, trust)["predicate"]
    assert found["result"] == "FAILED" and found["passedTests"] == []
    honest = an_eval(tmp_path / "ev", RUN_A, n=2)
    lines = (honest / "verdicts.jsonl").read_bytes().split(b"\n")
    (honest / "verdicts.jsonl").write_bytes(lines[0] + b"\n" + lines[0] + b"\n")
    assert results.test_result(honest, RUNNER, trust)["predicate"]["result"] == "FAILED"
    # with no pinned eval signers nothing can read as a pass
    clean = an_eval(tmp_path / "clean", RUN_A, n=2)
    assert results.test_result(clean, RUNNER, None)["predicate"]["result"] == "FAILED"
    assert results.test_result(clean, RUNNER, trust)["predicate"]["result"] == "PASSED"


def test_svr_refuses_an_optimizer_signed_decision(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    folder = an_eval(tmp_path / "ev", RUN_A)
    raw = (folder / "verdicts.jsonl").read_bytes()
    claim = {"action": "promote", "label": "prod", "candidate": RUN_A,
             "inputs": [{"uri": f"eval:{results.outcome(folder)['eval']}",
                         "digest": {"sha256": hashlib.sha256(raw).hexdigest()}}]}  # fmt: skip
    decision = _decision(key("optimizer"), RUN_A, claim, AT)
    (tmp_path / "decision.json").write_bytes(json.dumps(decision).encode("utf-8"))
    code, out, _ = tine(capsys, "exports", "svr", "decision.json", "--eval", "ev", "--key",
                        "scorer.key", "--repo", "r", "--json")  # fmt: skip
    assert code == 1 and json.loads(out)["reason"] == "svr.decision-untrusted"


def test_a_run_export_refuses_an_eval_of_another_run(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch)
    path = run_file(tmp_path)
    other = an_eval(tmp_path / "other", RUN_B)
    call = lambda: slsa.run_statement(path, RUNNER, evals=[other], repo=repo)  # noqa: E731
    assert _code(call) == "slsa.eval-mismatch"
    own = "run:sha256:" + verify_integrity(path).actual.rsplit(":", 1)[-1]
    mine = an_eval(tmp_path / "mine", own)
    assert slsa.run_statement(path, RUNNER, evals=[mine], repo=repo)["subject"]


def _lineage_world(tmp_path):
    folder = tmp_path / "r" / ".tine" / "lineage"
    ev = an_eval(tmp_path / "ev", RUN_A)
    one, two = {"code_tree": "sha256:" + "1" * 64}, {"code_tree": "sha256:" + "2" * 64}
    parent = _lineage.record(key("scorer"), run=RUN_B, artifacts=one, store=folder, at=AT)
    child = _lineage.record(key("scorer"), run=RUN_A, artifacts=two, store=folder,
                            parents=[parent["variant"]], evals=[ev], at=AT)  # fmt: skip
    return folder, parent["variant"], child["variant"]


def test_a_variant_whose_parent_record_was_dropped_is_refused(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch)
    folder, parent, child = _lineage_world(tmp_path)
    assert slsa.variant_statement(child, folder, RUNNER, repo=repo)["subject"]
    (folder / "variants" / f"{parent[7:]}.json").unlink()  # hide the tainted ancestor
    call = lambda: slsa.variant_statement(child, folder, RUNNER, repo=repo)  # noqa: E731
    assert _code(call) == "slsa.lineage-invalid"


def test_a_variant_justified_by_optimizer_signed_verdicts_is_refused(tmp_path, monkeypatch):
    repo = world(tmp_path, monkeypatch)
    folder = tmp_path / "r" / ".tine" / "lineage"
    ev = make_eval(tmp_path / "self", RUN_A, lambda i: True, n=3, signer=SEEDS["optimizer"])
    root = _lineage.record(key("scorer"), run=RUN_B, artifacts={"code_tree": "sha256:" + "1" * 64},
                           store=folder, at=AT)  # fmt: skip
    child = _lineage.record(key("optimizer"), run=RUN_A,
                            artifacts={"code_tree": "sha256:" + "3" * 64}, store=folder,
                            parents=[root["variant"]], evals=[ev], at=AT)  # fmt: skip
    call = lambda: slsa.variant_statement(child["variant"], folder, RUNNER, repo=repo)  # noqa: E731
    assert _code(call) == "slsa.lineage-invalid"


def test_verify_never_trusts_a_pinned_optimizer_key_even_when_pinned(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    an_eval(tmp_path / "ev", RUN_A)
    _code_, out, _ = tine(capsys, "exports", "test-result", "ev", "--key", "optimizer.key",
                          "--repo", "r")  # fmt: skip
    (tmp_path / "t.jsonl").write_bytes(out.encode("utf-8"))
    code, text, _ = tine(capsys, "exports", "test-result", "ev", "--repo", "r", "--verify",
                         "t.jsonl", "--pin", fingerprint(SEEDS["optimizer"]), "--json")  # fmt: skip
    assert code != 0 and json.loads(text)["reason"] == "export.untrusted"
    assert statement_of(out)["predicate"]["result"] == "PASSED"  # honest verdicts, wrong signer
