"""0.94: ``lineage record --addresses`` and the ``promote.eval-overlaps-issue`` check,
against evals that reuse an issue's evidence by derivation, by content or silently."""

from __future__ import annotations

import pytest

from opentine import _data_lineage as dl
from opentine import _issue_addresses as ia
from opentine import _issue_record as ir
from opentine._data_fingerprint import describe
from opentine._promote_issues import CODE, findings
from tests.issues_helpers import AT, SEEDS, failing, put_run, world
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import EVALER, key, make_eval, write_key
from tests.test_086_promote_plan import _tine

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

RULE = {"data": {"version": 1, "issue_disjoint": True}}
VARIANT = "sha256:" + "7" * 64


def eval_items(name: str, n: int = 40) -> list[dict]:
    """The items :func:`tests.promote_helpers.make_eval` scores for dataset *name*."""
    return [{"id": f"{name}-{i:03d}", "input": f"{name} {i}", "expected": "yes"} for i in range(n)]


def _setup(tmp_path, monkeypatch, extra=None):
    repo = world(tmp_path, monkeypatch, extra=extra)
    evidence = failing(repo, 3)
    issue = ir.record(repo, title="refund crash", evidence=evidence,
                      key=key(SEEDS["reviewer"]), at=AT)["issue"]  # fmt: skip
    candidate = put_run(repo, "the patched agent", "patched")
    ia.record(repo, variant=VARIANT, run=candidate, issues=[issue], key=key(SEEDS["optimizer"]),
              at=AT)  # fmt: skip
    return repo, evidence, issue, candidate


def _eval(tmp_path, candidate, name):
    return {"evals": make_eval(tmp_path / f"e-{name}", candidate, lambda i: True, dataset=name,
                               signer=EVALER)}  # fmt: skip


def _codes(rows):
    return [r["code"] for r in rows]


def test_a_disjoint_eval_passes_and_an_unrecorded_one_cannot_be_shown(tmp_path, monkeypatch):
    repo, _, _, candidate = _setup(tmp_path, monkeypatch, RULE)
    folders = _eval(tmp_path, candidate, "fresh-set")
    refused, _ = findings({}, repo.path, candidate, folders)
    assert _codes(refused) == [CODE] and "cannot be shown" in refused[0]["detail"]
    # a derivation by a key that is not an optimizer key carries the item fingerprints
    dl.derive(repo, "import", describe(eval_items("fresh-set")), key(SEEDS["stranger"]), AT,
              source="https://example.invalid/fresh")  # fmt: skip
    assert findings({}, repo.path, candidate, folders) == ([], [])


def test_an_optimizer_derivation_does_not_show_disjointness(tmp_path, monkeypatch):
    repo, _, _, candidate = _setup(tmp_path, monkeypatch, RULE)
    folders = _eval(tmp_path, candidate, "fresh-set")
    from opentine import _containment_records as records

    found = describe(eval_items("fresh-set"))
    claim = {"convention": dl.DERIVATION, "op": "import", "inputs": [], "output": found["digest"],
             "count": found["count"], "fingerprints": found["fingerprints"], "source": "x",
             "producing_runs": [], "self_generated": False,
             "deriver": records.fingerprint(key(SEEDS["optimizer"])), "at": AT}  # fmt: skip
    records.record(repo, put_run(repo, "anchor"), claim, key(SEEDS["optimizer"]),
                   "dataset-record:forged")  # fmt: skip
    refused, _ = findings({}, repo.path, candidate, folders)
    assert _codes(refused) == [CODE] and "non-optimizer" in refused[0]["detail"]


def test_an_eval_generated_from_evidence_runs_overlaps(tmp_path, monkeypatch):
    repo, evidence, _, candidate = _setup(tmp_path, monkeypatch)
    folders = _eval(tmp_path, candidate, "regen-set")
    dl.derive(repo, "generate", describe(eval_items("regen-set")), key(SEEDS["curator"]), AT,
              producing_runs=[evidence[1]])  # fmt: skip
    refused, advised = findings({}, repo.path, candidate, folders)
    assert refused == [] and _codes(advised) == [f"advisory:{CODE}"]  # D12: advisory by default
    assert evidence[1] in advised[0]["detail"]
    refused, _ = findings({"profile": "rsi"}, repo.path, candidate, folders)
    assert _codes(refused) == [CODE]


def test_an_eval_holding_evidence_text_overlaps_by_content(tmp_path, monkeypatch):
    repo, _, _, candidate = _setup(tmp_path, monkeypatch, RULE)
    # the evidence prompts, re-encoded into eval items nobody linked to the runs
    name = "refund-crash-case"
    folders = _eval(tmp_path, candidate, name)
    items = eval_items(name)
    for i in range(3):
        items[i]["input"] = f"refund-crash-case {i}: the refund tool times out"
    described = describe(eval_items(name))
    leaked = describe(items)
    described["fingerprints"] = sorted(set(described["fingerprints"]) | set(leaked["fingerprints"]))
    dl.derive(repo, "import", described, key(SEEDS["curator"]), AT, source="https://x.invalid/a")
    refused, _ = findings({}, repo.path, candidate, folders)
    assert _codes(refused) == [CODE] and "text(s) of the evidence runs" in refused[0]["detail"]


def test_only_cited_candidates_are_checked_and_an_unverified_issue_fails_closed(
    tmp_path, monkeypatch
):
    repo, _, issue, candidate = _setup(tmp_path, monkeypatch, RULE)
    other = put_run(repo, "an uncited variant run")
    assert findings({}, repo.path, other, _eval(tmp_path, other, "x-set")) == ([], [])
    from opentine import _containment_records as records

    claim = {"convention": ia.CLAIM, "variant": VARIANT, "issue": "iss-" + "1" * 16,
             "mutation_run": other, "signer": records.fingerprint(key(SEEDS["optimizer"])),
             "at": AT}  # fmt: skip
    records.record(repo, other, claim, key(SEEDS["optimizer"]), "dataset-record:addr:x")
    refused, _ = findings({}, repo.path, other, _eval(tmp_path, other, "y-set"))
    assert _codes(refused) == [CODE] and "no verified record" in refused[0]["detail"]


def test_lineage_record_addresses_checks_the_issue_first(tmp_path, monkeypatch, capsys):
    repo, _, issue, _ = _setup(tmp_path, monkeypatch)
    run = put_run(repo, "variant two")
    write_key(tmp_path / "opt.key", SEEDS["optimizer"])
    base = ("lineage", "record", "--run", run, "--code-tree", "sha256:" + "8" * 64, "--key",
            (tmp_path / "opt.key").as_posix(), "--at", AT, "--repo",
            repo.path.parent.as_posix(), "--json")  # fmt: skip
    code, _ = _tine(capsys, *base, "--addresses", "iss-" + "2" * 16)
    assert code == 1
    assert not (repo.path / "lineage" / "variants").exists()
    code, body = _tine(capsys, *base, "--addresses", issue)
    assert code == 0 and [a["issue"] for a in body["addresses"]] == [issue]
    assert ia.addressed(repo, run) == [issue]
