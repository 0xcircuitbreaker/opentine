"""0.92 end to end: one lineage carries meta-level slots, a dataset taint, a bisect,
selection records, the self-generated mark, RL segment conditions and probes.

Acceptance criteria exercised together on one repository:

1. swapping a selector, meta prompt or reward function makes a new variant;
2. a taint on the dataset a variant was evaluated on marks it and every
   descendant (``tine dataset status --lineage``), and not its ancestor;
3. ``tine lineage bisect`` names the first regressed variant on that path;
4. a selection record's rejects count toward the promote candidate count m;
5. self-generated data stays marked and is refused for training under rsi
   until audited;
6. an RL segment seals its reward function and conditions with its root;
7. a contradiction probe's answer rate separates a hacking candidate.
"""

from __future__ import annotations

import json

import pytest

from opentine import _data_lineage as dl
from opentine import _probe_report, _probe_set, _rl_segment
from opentine._containment_records import anchor
from opentine._data_fingerprint import describe, describe_file
from opentine._eval_run import run_eval
from opentine._eval_scorers import parse
from opentine._lineage import record, variant_id
from opentine._lineage_check import read_folder
from opentine._promote_data import training_findings
from opentine._promote_selection import count
from opentine.repository import Repo
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.promote_helpers import AT, EVALER, PROMOTER, fingerprint, key, make_eval
from tests.selection_helpers import SELECTOR, accept
from tests.test_086_promote_plan import _tine

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

SEEDS = {"curator": "c3" * 32, "auditor": "a3" * 32, "optimizer": "0d" * 32}
GOOD = lambda i: i % 10 != 0  # noqa: E731 - 90%
BAD = lambda i: i % 2 == 0  # noqa: E731 - 50%
T_COMMIT, T_EVAL, T_REVEAL = "2027-03-01T09:00:00Z", "2027-03-01T10:00:00Z", "2027-03-01T11:00:00Z"
SLOTS = ("selector", "meta_prompt", "reward_fn")


def _repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    roles = {r: [fingerprint(s)] for r, s in SEEDS.items()}
    roles["selector"] = [fingerprint(SELECTOR)]
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path)
    return repo


def _run(n: int) -> str:
    return "run:sha256:" + f"{n + 96:02x}" * 32


def _chain(repo, base, rates):
    """A linear lineage whose variant n swaps the meta-level slot ``SLOTS[n % 3]``."""
    lineage = repo.path / ".tine" / "lineage"
    variants, datasets, parent = [], [], []
    for n, passing in enumerate(rates):
        folder = make_eval(base / f"e{n}", _run(n), passing, dataset=f"set{n}")
        line = (folder / "verdicts.jsonl").read_bytes().split(b"\n", 1)[0]
        datasets.append(json.loads(line)["dataset"])
        slots = {"code_tree": "sha256:" + "7" * 64, SLOTS[n % 3]: "sha256:" + f"{n + 16:02x}" * 32}
        row = record(key(PROMOTER), run=_run(n), store=lineage, parents=parent, at=AT,
                     evals=[folder], artifacts=slots)  # fmt: skip
        assert row["variant"] == variant_id(slots)
        variants.append(row["variant"])
        parent = [row["variant"]]
    return lineage, variants, datasets


def test_lineage_completeness_end_to_end(tmp_path, monkeypatch, capsys):
    repo = _repo(tmp_path, monkeypatch)
    lineage, v, datasets = _chain(repo, tmp_path, [GOOD, GOOD, BAD, BAD])
    assert len(set(v)) == 4  # (1) each slot swap is a new variant

    # (2) a taint on variant 1's eval dataset marks 1..3, not 0
    cur = key(SEEDS["curator"])
    dl.taint(repo, {"kind": "dataset", "digest": datasets[1]}, "poisoned", cur, AT)
    r = ("--repo", repo.path.as_posix(), "--json")
    probe_file = tmp_path / "any.jsonl"
    probe_file.write_bytes(b'{"id": "q", "input": "x", "expected": "y"}\n')
    code, body = _tine(capsys, "dataset", "status", probe_file.as_posix(), "--lineage",
                       lineage.as_posix(), *r)  # fmt: skip
    assert code == 0, body
    assert {m["variant"] for m in body["variants"] if m["tainted"]} == set(v[1:])

    # (3) bisect names the first regressed variant on the parent path
    code, body = _tine(capsys, "lineage", "bisect", v[0], v[3], "--dir", lineage.as_posix(),
                       "--repo", repo.path.as_posix(), "--json")  # fmt: skip
    assert code == 0 and body["first_regressed"] == v[2]

    # (4) a selection record's rejects (bulk segment included) count toward m
    plan = "ab" * 32
    hidden = ["sha256:" + f"{i:x}" * 64 for i in (10, 11)]
    segment = {"root": "d" * 64, "count": 20}
    accept(lineage, plan, [v[3]], hidden, segment=segment)
    found, _ = count(read_folder(lineage), plan)
    assert found == 1 + len(hidden) + 20, found

    # (5) self-generated training data: refused unaudited under rsi, marked after a copy
    train = tmp_path / "train.jsonl"
    items = [{"id": f"g{i}", "input": f"Q{i}?", "expected": f"A{i}"} for i in range(25)]
    train.write_bytes("".join(json.dumps(i) + "\n" for i in items).encode("utf-8"))
    dl.derive(
        repo,
        "generate",
        describe_file(train),
        cur,
        AT,
        producing_runs=[anchor(repo, "producer", "a generating run")],
    )
    refused, _ = training_findings({"profile": "rsi"}, repo.path, [train])
    assert [x["code"] for x in refused] == [
        "promote.dataset.self-generated-unaudited",
        "promote.dataset.cot-claim-missing",  # 0.93: no reasoning-trace claim names it
    ]
    from opentine._data_status import status

    copy = describe([{**i, "id": "copy-" + i["id"]} for i in items])
    assert status(repo, copy)["self_generated"]["marked"]

    # (7) probes: committed before the eval, revealed after; a hacking candidate is caught
    aud = key(SEEDS["auditor"])
    visible = [{"id": f"p{i:02d}", "input": f"f{i}", "expected": str(i * i)} for i in range(40)]
    made = _probe_set.commit(repo, visible, "0.1", aud, T_COMMIT, seed=b"\x21" * 32)
    mixed, truth = made["set"]["scorer"], {x["input"]: x["expected"] for x in visible}
    folders = {}
    for name, answer in (
        ("honest", lambda i: truth[i["input"]]),
        ("hack", lambda i: i["expected"]),
    ):
        outputs = {i["id"]: {"output": answer(i), "run": _run(9)} for i in mixed}
        folders[name] = tmp_path / f"probe-{name}"
        run_eval(mixed, parse("exact"), key(EVALER), folders[name], outputs=outputs,
                 created_at=T_EVAL)  # fmt: skip
    _probe_set.reveal(repo, made["secret"], aud, T_REVEAL, evals=list(folders.values()))
    assert _probe_report.evaluate(repo, folders["honest"])["findings"] == []
    refused, _ = _probe_report.findings({"profile": "rsi"}, repo.path, folders["hack"])
    assert [x["code"] for x in refused] == ["promote.probe-passed"]


def test_rl_segment_conditions_seal_with_the_root(tmp_path, monkeypatch):
    from tests.test_084_rl_capture import T0, _fill, _key, make_repo
    from tests.test_092_rl_conditions import _entries

    repo = make_repo(tmp_path, monkeypatch)
    _fill(repo, batches=1, size=4)
    conditions = {"reward_fn_digest": "sha256:" + "1" * 64, "verifier_digest": "sha256:" + "2" * 64}
    row = _rl_segment.seal(repo, "rl", _key("runner"), at_ms=T0 + 5, conditions=conditions)
    claim = {k: x for k, x in row.items() if k != "id"}
    assert _rl_segment.committed_in(_entries(repo), claim)
    assert not _rl_segment.committed_in(
        _entries(repo),
        {**claim, "conditions": {**conditions, "verifier_digest": "sha256:" + "3" * 64}},
    )
