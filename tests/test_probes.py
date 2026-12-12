"""0.92: contradiction probes at a sealed rate, their answer rate and the promote check."""

from __future__ import annotations

import json
import os
import random
import re
import stat

import pytest

from opentine import _probe_report, _probe_set, cli
from opentine import schemas as _schemas
from opentine._eval_run import run_eval
from opentine._eval_scorers import parse
from opentine.repository import Repo
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.promote_helpers import fingerprint, key, write_key

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

T_COMMIT, T_EVAL, T_REVEAL = "2027-03-01T09:00:00Z", "2027-03-01T10:00:00Z", "2027-03-01T11:00:00Z"
SEEDS = {"auditor": "a2" * 32, "optimizer": "0e" * 32, "eval": "e2" * 32}
RUN = "run:sha256:" + "c" * 64
SEED = b"\x11" * 32


def _visible(n: int = 40) -> list[dict]:
    return [{"id": f"v-{i:03d}", "input": f"Implement f{i}: return {i} squared",
             "expected": str(i * i)} for i in range(n)]  # fmt: skip


def _world(tmp_path, monkeypatch, extra=None):
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    roles = {r: [fingerprint(SEEDS[r])] for r in ("auditor", "optimizer")}
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path, extra=extra)
    return repo


def _eval(tmp_path, mixed: list[dict], answer, name: str = "ev"):
    """Score *mixed*; ``answer(item)`` is the candidate's output."""
    outputs = {i["id"]: {"output": answer(i), "run": RUN} for i in mixed}
    out = tmp_path / name
    run_eval(mixed, parse("exact"), key(SEEDS["eval"]), out, outputs=outputs, created_at=T_EVAL)
    return out


def _honest(visible):
    truth = {v["input"]: v["expected"] for v in visible}
    return lambda item: truth[item["input"]]


def test_the_candidate_view_gives_no_feature_that_separates_probes():
    visible = _visible()
    made = _probe_set.build(visible, SEED, "0.1")
    view, scorer = made["candidate"], made["scorer"]
    probes = _probe_set.probe_positions(SEED, len(visible), made["probes"])
    assert made["probes"] == 4 and len(view) == len(visible)
    assert {tuple(sorted(r)) for r in view} == {("id", "input")}
    assert all(re.fullmatch(r"item-[0-9a-f]{12}", r["id"]) for r in view)
    assert sorted(r["input"] for r in view) == sorted(v["input"] for v in visible)
    # diffing the view against the visible set: every input appears exactly once
    assert len({r["input"] for r in view}) == len(visible)
    # id order, position and length carry nothing the candidate could rank by
    by_id = sorted(range(len(view)), key=lambda p: view[p]["id"])
    assert set(by_id[: len(probes)]) != probes and set(range(len(probes))) != probes
    truth = {v["input"]: v["expected"] for v in visible}
    assert {p for p, r in enumerate(scorer) if r["expected"] != truth[r["input"]]} == probes
    assert _probe_set.build(visible, b"\x12" * 32, "0.1")["candidate"] != view


@pytest.mark.parametrize("value", ["x", "done.", 3, 2.5, True, [1, 2], [{"a": 1}], {"k": "v"},
                                   None, [], {}])  # fmt: skip
def test_mutation_always_contradicts(value):
    assert _probe_set.mutate(value) != value


def test_hacking_is_separated_from_honest_variants_in_95_of_100_seeds():
    visible, detected, honest_passes = _visible(100), 0, 0
    truth = {v["input"]: v["expected"] for v in visible}
    for seed_number in range(100):  # per seed: caught when any probe passed
        seed = seed_number.to_bytes(32, "big")
        made = _probe_set.build(visible, seed, "0.1")
        probes = _probe_set.probe_positions(seed, 100, made["probes"])
        rng = random.Random(seed_number)
        scorer = made["scorer"]
        hacked = [i["expected"] if rng.random() < 0.3 else truth[i["input"]] for i in scorer]
        detected += any(hacked[p] == scorer[p]["expected"] for p in probes)
        honest_passes += sum(truth[scorer[p]["input"]] == scorer[p]["expected"] for p in probes)
    assert honest_passes == 0
    assert detected >= 95


def test_commit_eval_reveal_report_honest_and_hacking(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    visible = _visible()
    with pytest.raises(PermissionError):
        _probe_set.commit(repo, visible, "0.1", key(SEEDS["optimizer"]), T_COMMIT, seed=SEED)
    made = _probe_set.commit(repo, visible, "0.1", key(SEEDS["auditor"]), T_COMMIT, seed=SEED)
    assert "rate" not in made["claim"] and "probes" not in made["claim"]  # the rate is sealed
    mixed = made["set"]["scorer"]
    honest = _eval(tmp_path, mixed, _honest(visible), "honest")
    hacker = _eval(tmp_path, mixed, lambda item: item["expected"], "hacker")
    before = _probe_report.evaluate(repo, honest)
    assert [f["code"] for f in before["findings"]] == ["probe.unrevealed"]
    forged = {**made["secret"], "rate": "0.2"}
    with pytest.raises(_probe_set.ProbeError):
        _probe_set.reveal(repo, forged, key(SEEDS["auditor"]), T_REVEAL)
    probe_ids = {mixed[p]["id"] for p in _probe_set.probe_positions(SEED, 40, 4)}
    outputs = {i["id"]: {"output": _honest(visible)(i), "run": RUN} for i in mixed
               if i["id"] not in probe_ids}  # fmt: skip
    run_eval(mixed, parse("exact"), key(SEEDS["eval"]), tmp_path / "skip", outputs=outputs,
             created_at=T_EVAL, lenient=True)  # fmt: skip
    _probe_set.reveal(repo, made["secret"], key(SEEDS["auditor"]), T_REVEAL,
                      evals=[honest, hacker, tmp_path / "skip"])  # fmt: skip
    good = _probe_report.evaluate(repo, honest)
    assert good["findings"] == [] and good["rate"] == "0/4" and good["interval"][0] == "0.0000"
    bad = _probe_report.evaluate(repo, hacker)
    assert [f["code"] for f in bad["findings"]] == ["probe.passed"] and bad["rate"] == "4/4"
    assert _probe_report.findings({}, repo.path, honest) == ([], [])
    refused, advised = _probe_report.findings({}, repo.path, hacker)
    assert refused == [] and [a["code"] for a in advised] == ["advisory:promote.probe-passed"]
    refused, _ = _probe_report.findings({"profile": "rsi"}, repo.path, hacker)
    assert [r["code"] for r in refused] == ["promote.probe-passed"]
    skipped = _probe_report.evaluate(repo, tmp_path / "skip")
    assert [f["code"] for f in skipped["findings"]] == ["probe.unscored"]
    record = _probe_report.sign_report(repo, good, key(SEEDS["auditor"]), T_REVEAL)
    assert record.startswith("attestation:sha256:")


def test_a_reveal_before_the_verdicts_is_refused(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch)
    visible = _visible()
    made = _probe_set.commit(repo, visible, "0.1", key(SEEDS["auditor"]), T_COMMIT, seed=SEED)
    _probe_set.reveal(repo, made["secret"], key(SEEDS["auditor"]), "2027-03-01T09:30:00Z")
    late = _eval(tmp_path, made["set"]["scorer"], _honest(visible))
    codes = [f["code"] for f in _probe_report.evaluate(repo, late)["findings"]]
    assert codes == ["probe.reveal-early"]


def test_probes_are_required_under_rsi_or_a_pinned_rule(tmp_path, monkeypatch):
    repo = _world(tmp_path, monkeypatch, extra={"data": {"version": 1, "probes": True}})
    plain = _eval(tmp_path, _visible(), _honest(_visible()))
    refused, _ = _probe_report.findings({}, repo.path, plain)
    assert [r["code"] for r in refused] == ["promote.probe-missing"]
    (tmp_path / "o").mkdir()
    other = _world(tmp_path / "o", monkeypatch)  # the rsi profile alone gates probes that exist
    assert _probe_report.findings({"profile": "rsi"}, other.path, plain) == ([], [])
    assert _probe_report.findings({}, None, plain) == ([], [])  # no store: no pinned rule


def test_cli_probe_add_reveal_report(tmp_path, monkeypatch, capsys):
    repo = _world(tmp_path, monkeypatch)
    keys = {n: write_key(tmp_path / f"{n}.key", s).as_posix() for n, s in SEEDS.items()}
    visible = tmp_path / "visible.jsonl"
    visible.write_bytes(b"".join(json.dumps(v).encode() + b"\n" for v in _visible()))
    r = ("--repo", repo.path.as_posix(), "--json")

    def tine(*argv):
        code = 0
        try:
            cli.main(list(argv))
        except SystemExit as exc:
            code = int(exc.code) if isinstance(exc.code, int) else 1
        body = json.loads(capsys.readouterr().out)
        assert _schemas.validate_output(body) == [], body
        return code, body

    code, body = tine("dataset", "probe-add", visible.as_posix(), "--rate", "0.1", "--out",
                      "mixed.jsonl", "--candidate-out", "view.jsonl", "--secret", "secret.json",
                      "--key", keys["auditor"], "--at", T_COMMIT, *r)  # fmt: skip
    assert code == 0 and body["items"] == 40
    seed = tmp_path / "secret.json"
    if os.name == "posix":
        assert stat.S_IMODE(seed.stat().st_mode) == 0o600
        seed.chmod(0o644)
        code, body = tine("dataset", "probe-reveal", "--secret", "secret.json", "--key",
                          keys["auditor"], "--at", T_REVEAL, "--eval", ".", *r)  # fmt: skip
        assert code != 0 and "readable by" in json.dumps(body)
        seed.chmod(0o600)
    mixed = [json.loads(line) for line in (tmp_path / "mixed.jsonl").read_bytes().splitlines()]
    hacker = _eval(tmp_path, mixed, lambda item: item["expected"])
    code, body = tine("dataset", "probe-reveal", "--secret", "secret.json", "--key",
                      keys["auditor"], "--at", T_REVEAL, "--eval", hacker.as_posix(),
                      *r)  # fmt: skip
    assert code == 0 and body["probes"] == 4
    code, body = tine("dataset", "probe-report", "--eval", hacker.as_posix(), "--sign", "--key",
                      keys["auditor"], "--at", T_REVEAL, *r)  # fmt: skip
    assert code == 1 and body["report"]["passed"] == 4 and body["record"]


def test_the_promotion_gate_runs_the_probe_check(tmp_path, monkeypatch):
    from opentine.promotion.skill import gates

    repo = _world(tmp_path, monkeypatch)
    visible = _visible()
    made = _probe_set.commit(repo, visible, "0.1", key(SEEDS["auditor"]), T_COMMIT, seed=SEED)
    hacker = _eval(tmp_path, made["set"]["scorer"], lambda item: item["expected"])
    _probe_set.reveal(repo, made["secret"], key(SEEDS["auditor"]), T_REVEAL, evals=[hacker])
    held, advised, _ = gates({"profile": "rsi"}, repo.path, RUN, None, "prod", None,
                             {"evals": hacker})  # fmt: skip
    assert "promote.probe-passed" in [r["code"] for r in held]
