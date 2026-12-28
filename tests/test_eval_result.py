"""An eval result is bound to its outputs and to the run they came from."""

from __future__ import annotations

import json
import shutil

import pytest

from opentine import Recorder, Repo, TraceEvent, cli
from opentine import schemas as _schemas
from opentine._eval_origin import Produced
from opentine._eval_result import RESULT, RUN_RESULT
from opentine._eval_run import verify_eval
from tests.promote_helpers import AT, EVALER, PROMOTER, fingerprint, write_key
from tests.test_eval_compare import _tine

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")


def record(repo, answer, *, ref="heads/main", time=1.0, kind="model", inputs=None):
    recorder = Recorder.start(repo, ref=ref, prompt="Q", capture=False)
    recorder.append(TraceEvent(kind, time, "t", "s", inputs=inputs or {"prompt": "the key is Rome"},
                               outputs=answer))  # fmt: skip
    return recorder.finalize()


class Bench:
    def __init__(self, base, capsys):
        self.base, self.capsys = base, capsys
        self.repo = Repo.init(base / "repo")
        self.key = write_key(base / "eval.key", EVALER)

    def eval(self, rows, name="out", *extra, repo=None):
        """``rows``: ``(output, run)`` per item, expected ``Paris``."""
        data, outputs = self.base / "data.jsonl", self.base / f"{name}.jsonl"
        data.write_bytes(b"".join(
            json.dumps({"id": f"q{i}", "input": "Q", "expected": "Paris"}).encode() + b"\n"
            for i in range(len(rows))))  # fmt: skip
        outputs.write_bytes(b"".join(
            json.dumps({"id": f"q{i}", "output": out, "run": run}).encode() + b"\n"
            for i, (out, run) in enumerate(rows)))  # fmt: skip
        return _tine(self.capsys, "eval", "run", data.as_posix(), "--scorer", "exact", "--key",
                     self.key.as_posix(), "--out", (self.base / name).as_posix(), "--outputs",
                     outputs.as_posix(), "--repo", (repo or self.base / "repo").as_posix(),
                     "--created-at", AT, "--json", *extra)  # fmt: skip

    def query(self, sql, *extra):
        return _tine(self.capsys, "query", sql, "--repo", (self.base / "repo").as_posix(),
                     "--json", *extra)  # fmt: skip


@pytest.fixture
def bench(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_CONFIG_HOME", (tmp_path / "config").as_posix())
    return Bench(tmp_path, capsys)


def test_an_output_the_run_did_not_produce_is_refused_and_nothing_is_written(bench):
    paris = record(bench.repo, {"text": "Paris"})
    lyon = record(bench.repo, {"text": "Lyon"}, ref="heads/other")
    code, row = bench.eval([("Paris", paris), ("Paris", lyon)])
    assert code == 1 and row["ok"] is False
    assert [r["code"] for r in row["refusals"]] == ["eval.run-mismatch"]
    assert lyon in row["refusals"][0]["detail"] and "q1" in row["refusals"][0]["detail"]
    assert not (bench.base / "out").exists()
    assert bench.repo.attestations_for(paris) == ()


def test_the_prompt_is_not_an_output(bench):
    run = record(bench.repo, {"text": "Paris"})  # its prompt says "the key is Rome"
    assert bench.eval([("Rome", run)])[0] == 1


def test_a_result_is_found_again_from_its_run_and_from_the_index(bench):
    run = record(bench.repo, {"text": "Paris"})
    other = record(bench.repo, {"text": "I think it is Lyon."}, ref="heads/other")
    code, row = bench.eval([("Paris", run), ("Lyon", other), ("Paris", run)])
    assert code == 0 and len(row["attestations"]) == 2, row
    (oid,) = bench.repo.attestations_for(run)
    payload = bench.repo.get(oid).payload()
    claim = payload["claim"]
    assert _schemas.validate(claim, "opentine-eval-run-result-1")[1] == []
    assert claim["schema"] == RUN_RESULT and claim["result"] == row["result"]
    assert (claim["items"], claim["passed"], claim["mean_score"]) == (2, 2, "1.000000")
    assert (claim["exact"], claim["contained"], claim["experimental"]) == (2, 0, False)
    assert payload["signer"] == fingerprint(EVALER)
    assert bench.repo.verify_attestation(oid, trust_embedded=True).ok
    assert bench.repo.fsck().ok
    sql = f"SELECT oid, target, result, passed, contained, signed FROM eval_results " \
          f"WHERE result = '{row['result']}' ORDER BY passed"  # fmt: skip
    code, body = bench.query(sql, "--verify")
    assert code == 0
    assert [(r["target"], r["passed"], r["contained"], r["signed"]) for r in body["rows"]] == [
        (other, 0, 1, 1), (run, 2, 0, 1)]  # fmt: skip


def test_the_result_id_tells_two_runs_scored_in_one_second_apart(bench):
    first = record(bench.repo, {"text": "Paris"})
    second = record(bench.repo, {"text": "Paris"}, ref="heads/other", time=2.0)
    one, two = bench.eval([("Paris", first)], "one")[1], bench.eval([("Paris", second)], "two")[1]
    assert one["eval"] == two["eval"] and one["result"] != two["result"]
    assert bench.eval([("Paris", first)], "again")[1]["result"] == one["result"]


def test_without_a_stored_run_the_result_says_unchecked(bench):
    code, row = bench.eval([("Paris", "elsewhere")], repo=bench.base / "nowhere")
    assert code == 0 and row["attestations"] == []
    (note,) = row["advisories"]
    assert note["code"] == "advisory:eval.run-unchecked" and "elsewhere" in note["detail"]
    doc = json.loads((bench.base / "out" / "result.json").read_text("utf-8"))
    assert doc["claim"]["schema"] == RESULT
    assert _schemas.validate(doc["claim"], "opentine-eval-result-1")[1] == []
    (seen,) = doc["claim"]["runs"]
    assert (seen["run"], seen["exact"], seen["contained"], seen["unchecked"]) == (
        "elsewhere", 0, 0, 1)  # fmt: skip


def test_verify_refuses_a_result_that_is_not_of_these_verdicts(bench):
    run = record(bench.repo, {"text": "Paris"})
    other = record(bench.repo, {"text": "Paris"}, ref="heads/other", time=2.0)
    bench.eval([("Paris", run)], "one")
    bench.eval([("Paris", other)], "two")
    one, two = bench.base / "one", bench.base / "two"
    assert verify_eval(one)["ok"]
    held = (one / "result.json").read_bytes()

    def why():
        found = verify_eval(one)
        assert not found["ok"]
        assert {f["reason"] for f in found["failures"]} == {"eval.summary-mismatch"}
        return found["failures"][0]["detail"]

    shutil.copyfile(two / "result.json", one / "result.json")
    assert "other verdicts" in why()
    doc = json.loads(held)
    doc["claim"]["outputs"][0]["output"] = "sha256:" + "0" * 64
    (one / "result.json").write_text(json.dumps(doc), "utf-8")
    assert "result id" in why()
    (one / "result.json").unlink()
    assert "missing" in why()
    (one / "result.json").write_bytes(held)
    assert verify_eval(one)["ok"]
    coverage = (one / "coverage.json").read_bytes()
    (one / "coverage.json").write_bytes(coverage.replace(b'"epochs": 1', b'"epochs": 2'))
    assert "coverage.json is not" in why()
    (one / "coverage.json").unlink()
    assert "coverage.json is missing" in why()


def test_a_result_signed_by_another_key_is_refused(bench):
    from opentine._eval_plan import _sign
    from tests.promote_helpers import key

    bench.eval([("Paris", record(bench.repo, {"text": "Paris"}))])
    path = bench.base / "out" / "result.json"
    claim = json.loads(path.read_text("utf-8"))["claim"]
    path.write_text(json.dumps(_sign(key(PROMOTER), claim, claim["eval"], AT)), "utf-8")
    assert "not signed by the key" in verify_eval(bench.base / "out")["failures"][0]["detail"]


def test_a_folder_written_before_results_still_verifies(bench):
    bench.eval([("Paris", record(bench.repo, {"text": "Paris"}))])
    folder = bench.base / "out"
    (folder / "result.json").unlink()
    summary = json.loads((folder / "eval.json").read_text("utf-8"))
    del summary["result"]
    (folder / "eval.json").write_text(json.dumps(summary), "utf-8")
    assert verify_eval(folder)["ok"]
    code, row = _tine(bench.capsys, "eval", "verify", folder.as_posix(), "--json")
    assert code == 0 and [n["code"] for n in row["advisories"]] == ["advisory:eval.result-missing"]


def test_a_shortened_run_name_is_refused(bench):
    """Each of these means a run the repository holds, and none was checked against it."""
    run = record(bench.repo, {"text": "Lyon"})
    for name in ("main", "MAIN", run[:24], run.removeprefix("run:"), run.upper()):
        code, row = bench.eval([("Paris", name)])
        assert code == 1 and row["refusals"][0]["code"] == "eval.run-mismatch", name
        assert run in row["refusals"][0]["detail"]
        assert not (bench.base / "out").exists()


@pytest.mark.parametrize(
    ("kind", "inputs", "outputs", "output", "how"),
    [
        ("model", None, {"text": " Paris\n"}, "Paris", "exact"),
        ("model", None, {"text": '{"answer": {"city": "Paris"}}'}, {"city": "Paris"}, "exact"),
        ("model", None, {"n": 42}, 42, "exact"),
        ("model", None, {"text": "It is 42."}, 42, "contained"),
        ("model", None, {"text": "It is 142."}, "42", None),
        ("model", None, {"text": "Paris"}, "", None),
        ("model", None, {}, "", "exact"),
        ("tool", {"answer": "Paris"}, {"ok": True}, "Paris", "tool_input"),
        ("tool", {"q": "Rome or Oslo"}, {"text": "Lyon"}, "Rome", "tool_input"),
        ("tool", {"q": "Rome"}, {"text": "Rome"}, "Rome", "exact"),
        # another number is not the answer
        ("model", None, {"text": "The value is 3.14."}, 3, None),
        ("model", None, {"text": "The value is 3.14."}, "14", None),
        ("model", None, {"text": "The value is 3.14."}, "3.14", "contained"),
        ("model", None, {"text": "It is 42.0"}, 42, "contained"),
        ("model", None, {"text": "The answer is -5"}, "5", None),
        ("model", None, {"text": "The answer is \u22125 m"}, "5 m", None),
        ("model", None, {"text": "The answer is -5"}, -5, "contained"),
        ("model", None, {"text": "between 3-5 (7), then 9."}, "5", "contained"),
        ("model", None, {"text": "between 3-5 (7), then 9."}, 7, "contained"),
        ("model", None, {"text": "between 3-5 (7), then 9."}, 9, "contained"),
        ("model", None, {"text": "1,000,000 people"}, "1", None),
        ("model", None, {"text": "1\u00a0000 people"}, "1", None),
        ("model", None, {"text": "score 0.95"}, 95, None),
        ("model", None, {"text": "score .95"}, 95, None),
        ("model", None, {"text": "2e-5 or 7"}, 2, None),
        # an empty answer the run recorded
        ("model", None, {"q0": "Lyon", "q1": ""}, None, "contained"),
        ("model", None, {"q0": "Lyon", "q1": ""}, [], "contained"),
        ("model", None, {"q0": "Lyon", "q1": ""}, "  ", "contained"),
        ("model", None, {"q0": "Lyon"}, [], None),
        ("model", {"answer": "Paris"}, {"ok": True}, "Paris", None),
    ],
)
def test_what_counts_as_an_output_of_a_run(bench, kind, inputs, outputs, output, how):
    run = record(bench.repo, outputs, kind=kind, inputs=inputs)
    assert Produced(bench.repo.load_run(run)).how(output) == how


def test_a_redacted_output_still_matches_the_run_that_stored_it(bench):
    secret = "sk-proj-" + "a1B2c3D4" * 5
    run = record(bench.repo, {"text": f"the key is {secret}"})
    assert secret not in str(bench.repo.load_run(run).steps[0].outputs)
    # Another secret is redacted to the same text, so this is not an exact match.
    assert Produced(bench.repo.load_run(run)).how(f"the key is {secret}") == "contained"


def test_eval_ci_checks_the_runs_too(bench):
    run = record(bench.repo, {"text": "Lyon"})
    root = bench.base / "repo"
    (root / "data.jsonl").write_text(json.dumps(
        {"id": "q", "input": "Q", "expected": "Paris", "output": "Paris", "run": run}) + "\n",
        "utf-8")  # fmt: skip
    config = '[[eval]]\nname = "smoke"\ndataset = "data.jsonl"\nscorer = "exact"\n'
    (root / ".tine" / "evals.toml").write_text(config, "utf-8")
    with pytest.raises(SystemExit) as caught:
        cli.main(["eval", "ci", "--key", bench.key.as_posix(), "--repo", root.as_posix()])
    assert caught.value.code == 1
    assert "eval.run-mismatch" in "".join(bench.capsys.readouterr())
    assert not (root / ".tine" / "evals" / "smoke").exists()


def test_eval_ci_says_which_runs_it_did_not_check(bench):
    root = bench.base / "repo"
    (root / "data.jsonl").write_text(json.dumps(
        {"id": "q", "input": "Q", "expected": "Paris", "output": "Paris", "run": "away"}) + "\n",
        "utf-8")  # fmt: skip
    config = '[[eval]]\nname = "smoke"\ndataset = "data.jsonl"\nscorer = "exact"\n'
    (root / ".tine" / "evals.toml").write_text(config, "utf-8")
    code, row = _tine(bench.capsys, "eval", "ci", "--key", bench.key.as_posix(), "--repo",
                      root.as_posix(), "--json")  # fmt: skip
    (note,) = row["advisories"]
    assert code == 0 and note["detail"].startswith("smoke: 1 output(s) not checked")
