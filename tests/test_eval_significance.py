"""``tine eval compare`` always reports n and a significance result, and says when it cannot."""

from __future__ import annotations

import json

import pytest

from opentine import _eval_significance as sig
from opentine import _eval_stats
from opentine._eval_coverage import keyed_outputs
from opentine._eval_run import compare, run_eval
from opentine._eval_scorers import parse
from tests.promote_helpers import AT, EVALER, RUN_A, RUN_B, key, make_eval, write_key
from tests.test_eval_compare import _tine

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")


@pytest.fixture(autouse=True)
def config(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", (tmp_path / "config").as_posix())


def _pair(base, *, n=40, before=lambda i: i % 2 == 0, after=lambda i: i % 10 != 0, **kw):
    return (make_eval(base / "a", RUN_A, before, n=n).as_posix(),
            make_eval(base / "b", RUN_B, after, n=n, **kw).as_posix())  # fmt: skip


def test_json_always_has_n_the_test_and_an_interval(tmp_path, capsys):
    code, row = _tine(capsys, "eval", "compare", *_pair(tmp_path), "--json")
    found = row["significance"]
    assert code == 0 and "stats" not in row
    assert (found["n"], found["unit"], found["reason"]) == (40, "item", None)
    assert found["significant"] == ["score", "pass_rate"]
    m = found["metrics"]["pass_rate"]
    assert (m["test"], m["interval"], m["delta"]) == ("mcnemar-exact", "newcombe", "0.400000")
    assert m["discordant"] == {"lost": 4, "gained": 20}
    assert float(m["p_value"]) == pytest.approx(0.0015440, abs=1e-6)
    assert 0 < float(m["ci"][0]) < 0.4 < float(m["ci"][1])
    m = found["metrics"]["score"]
    assert (m["test"], m["interval"]) == ("permutation", "paired-bootstrap")
    assert float(m["ci"][0]) > 0


def test_text_states_n_the_test_and_the_call(tmp_path, capsys):
    from opentine import cli

    cli.main(["eval", "compare", *_pair(tmp_path)])
    out = " ".join(capsys.readouterr().out.split())
    assert "significance n=40 items alpha=0.05" in out
    assert "mcnemar-exact; newcombe interval) significant improvement" in out


@pytest.mark.parametrize("method", [None, "paired-bootstrap"])
def test_a_tiny_sample_is_never_called_significant(tmp_path, capsys, method):
    """Nine of nine items fixed: p = 0.0039, and still no call."""
    pair = _pair(tmp_path, n=9, before=lambda i: False, after=lambda i: True)
    extra = ("--ci", method) if method else ()
    code, row = _tine(capsys, "eval", "compare", *pair, *extra, "--json")
    found = row["significance"]
    assert code == 0 and found["n"] == 9 and found["significant"] == []
    assert found["reason"] == "sample-too-small" and found["min_n"] == 10
    assert float(found["metrics"]["pass_rate"]["p_value"]) < 0.05
    from opentine import cli

    cli.main(["eval", "compare", *pair, *extra])
    out = " ".join(capsys.readouterr().out.split())
    assert "no call: n=9, at least 10 needed" in out
    assert "improvement" not in out


def test_a_tiny_comparison_is_not_attested(tmp_path, capsys):
    pair = _pair(tmp_path, n=9, before=lambda i: False, after=lambda i: True)
    out = tmp_path / "compare.json"
    code, _ = _tine(capsys, "eval", "compare", *pair, "--ci", "permutation", "--attest",
                    write_key(tmp_path / "k.key", EVALER).as_posix(), "--out", out.as_posix(),
                    "--json")  # fmt: skip
    assert code == 1 and not out.exists()


def test_ten_items_can_be_significant(tmp_path):
    a, b = _pair(tmp_path, n=10, before=lambda i: False, after=lambda i: True)
    assert compare(a, b)["significance"]["significant"] == ["score", "pass_rate"]


def test_no_change_is_not_significant_and_keeps_a_wide_interval(tmp_path):
    a, b = _pair(tmp_path, n=12, before=lambda i: i > 2, after=lambda i: i > 2)
    m = compare(a, b)["significance"]["metrics"]["pass_rate"]
    assert (m["p_value"], m["reason"]) == ("1.000000", "not-significant")
    assert float(m["ci"][0]) < 0 < float(m["ci"][1])


def test_evals_under_another_threshold_are_not_compared(tmp_path):
    a, b = _pair(tmp_path, threshold=0.0)
    found = compare(a, b)["significance"]
    assert found["reason"] == "not-comparable" and found["significant"] == []


def test_a_shared_id_with_another_question_is_not_compared(tmp_path):
    items = [{"id": f"main-{i:03d}", "input": "another", "expected": "yes"} for i in range(40)]
    outputs = {row["id"]: {"output": "yes", "run": RUN_B} for row in items}
    run_eval(items, parse("exact"), key(EVALER), tmp_path / "c", outputs=outputs, created_at=AT)
    a = make_eval(tmp_path / "a", RUN_A, lambda i: False)
    assert compare(a, tmp_path / "c")["significance"]["reason"] == "not-comparable"


def test_an_eval_that_does_not_verify_gets_no_call(tmp_path):
    a, b = _pair(tmp_path)
    path = tmp_path / "b" / "verdicts.jsonl"
    path.write_bytes(path.read_bytes().replace(b'"passed": false', b'"passed": true', 1))
    row = compare(a, b)
    assert row["ok"] is False and row["significance"]["reason"] == "eval-not-verified"


def _epochs(out, run, epochs, *, clusters=False, n=8):
    items = [{"id": f"q{i}", "input": str(i), "expected": "yes",
              **({"metadata": {"family": f"f{i // 4}"}} if clusters else {})}
             for i in range(n)]  # fmt: skip
    outputs = [{"id": f"q{i}", "epoch": e if epochs > 1 else None, "output": run[1], "run": run[0]}
               for i in range(n) for e in range(epochs)]  # fmt: skip
    run_eval(items, parse("exact"), key(EVALER), out, epochs=epochs, created_at=AT,
             cluster_key="family" if clusters else None,
             outputs=keyed_outputs(outputs))  # fmt: skip
    return out


def test_epochs_of_one_item_are_not_more_items(tmp_path):
    """Eight items scored five times are eight, not forty."""
    a = _epochs(tmp_path / "a", (RUN_A, "no"), 5)
    b = _epochs(tmp_path / "b", (RUN_B, "yes"), 5)
    found = compare(a, b)["significance"]
    assert (found["n"], found["reason"]) == (8, "sample-too-small")
    assert found["metrics"]["pass_rate"]["test"] == "permutation"


def test_clustered_items_count_as_clusters(tmp_path):
    a = _epochs(tmp_path / "a", (RUN_A, "no"), 2, clusters=True, n=24)
    b = _epochs(tmp_path / "b", (RUN_B, "yes"), 2, clusters=True, n=24)
    found = compare(a, b)["significance"]
    assert (found["n"], found["unit"], found["reason"]) == (6, "cluster", "sample-too-small")


def _rows(scores):
    return [{"item": f"q{i}", "item_digest": "d", "scorer": "s", "scorer_version": "1",
             "threshold": "1", "score": s, "passed": s == "1"}
            for i, s in enumerate(scores)]  # fmt: skip


def test_many_items_use_the_normal_approximation():
    n = 1001
    left, right = _rows(["0.5"] * n), _rows(["0.6" if i % 3 else "0.4" for i in range(n)])
    m = sig.significance(left, right, ok=True)["metrics"]["score"]
    assert (m["test"], m["interval"], m["significant"]) == ("paired-z", "normal", True)


def test_an_interval_the_resamples_cannot_resolve_is_not_given():
    left, right = _rows(["0"] * 20), _rows(["0.5"] * 20)
    m = sig.significance(left, right, ok=True, alpha="0.001", resamples=1000)["metrics"]["score"]
    assert (m["ci"], m["reason"]) == (None, "interval-unresolved")


def test_ci_refuses_an_alpha_the_bootstrap_cannot_resolve(tmp_path):
    from opentine._eval_compare import statistical

    a, b = _pair(tmp_path)
    with pytest.raises(ValueError, match="at least 2000"):
        statistical(a, b, method="paired-bootstrap", alpha="0.001", seed=0, resamples=1000)


def test_the_published_stats_convention_is_unchanged(tmp_path):
    """``--ci`` numbers are reproduced from old exports, so ``stats`` keeps its shape."""
    a, b = _pair(tmp_path)
    from opentine._eval_compare import statistical

    row = statistical(a, b, method="permutation", alpha="0.05", seed=0, resamples=200)
    assert row["stats"] == _eval_stats.compute(json.loads(json.dumps(row["export"])))
    assert "significance" not in row["stats"]


@pytest.mark.parametrize("damage", ["missing", "malformed", "another eval's"])
def test_epochs_without_their_coverage_get_no_call(tmp_path, damage):
    """Without coverage.json forty verdicts of eight items would count as forty items."""
    a = _epochs(tmp_path / "a", (RUN_A, "no"), 5)
    b = _epochs(tmp_path / "b", (RUN_B, "yes"), 5)
    other = _epochs(tmp_path / "c", (RUN_B, "yes"), 1, n=9)
    for folder in (a, b):
        path = folder / "coverage.json"
        if damage == "missing":
            path.unlink()
            (folder / "eval.json").unlink()  # the item ids still say it
        else:
            path.write_bytes(b"{}" if damage == "malformed"
                             else (other / "coverage.json").read_bytes())  # fmt: skip
    found = compare(a, b)["significance"]
    assert (found["reason"], found["significant"]) == ("coverage-missing", [])


def test_clusters_without_their_coverage_get_no_call(tmp_path):
    a = _epochs(tmp_path / "a", (RUN_A, "no"), 1, clusters=True, n=24)
    b = _epochs(tmp_path / "b", (RUN_B, "yes"), 1, clusters=True, n=24)
    (a / "coverage.json").unlink()
    assert compare(a, b)["significance"]["reason"] == "coverage-missing"


def test_evals_that_cluster_an_item_differently_get_no_call(tmp_path):
    folders = []
    for name, field in (("a", "g"), ("b", "h")):
        items = [{"id": f"q{i}", "input": str(i), "expected": "yes",
                  "metadata": {"g": f"g{i % 5}", "h": f"h{i}"}} for i in range(40)]  # fmt: skip
        outputs = {f"q{i}": {"output": "yes" if name == "b" else "no", "run": RUN_A}
                   for i in range(40)}  # fmt: skip
        run_eval(items, parse("exact"), key(EVALER), tmp_path / name, outputs=outputs,
                 created_at=AT, cluster_key=field)  # fmt: skip
        folders.append(tmp_path / name)
    found = compare(*folders)["significance"]
    assert (found["reason"], found["significant"]) == ("clusters-differ", [])


def test_items_scored_on_one_side_only_get_no_call(tmp_path, capsys):
    """Twenty items that A failed and B passed, of a hundred, are a chosen part."""
    a = make_eval(tmp_path / "a", RUN_A, lambda i: i >= 50, n=100)
    b = make_eval(tmp_path / "b", RUN_B, lambda i: True, n=100, keep=lambda i: i < 20)
    found = compare(a, b)["significance"]
    assert (found["reason"], found["significant"]) == ("items-differ", [])
    assert (found["n"], found["unpaired"]) == (20, {"a": 80, "b": 0})
    from opentine import cli

    cli.main(["eval", "compare", a.as_posix(), b.as_posix()])
    out = " ".join(capsys.readouterr().out.split())
    assert "80 only in A, 0 only in B" in out and "improvement" not in out


def test_mcnemar_does_each_term_once(monkeypatch):
    """Computing every binomial coefficient anew made ten thousand flips take seconds."""
    import math
    from fractions import Fraction

    def old(lost, gained):
        n = lost + gained
        tail = sum(math.comb(n, i) for i in range(min(lost, gained) + 1))
        return min(Fraction(1), Fraction(2 * tail, 2**n))

    pairs = [(0, 0), (0, 10), (4, 20), (3, 3), (1, 8), (120, 90)]
    expected = [old(*pair) for pair in pairs]
    monkeypatch.setattr(math, "comb", lambda *_: pytest.fail("math.comb per term"))
    assert [sig.mcnemar(*pair) for pair in pairs] == expected
    assert sig.mcnemar(5000, 5000) == 1


def test_few_changes_among_many_items_are_not_called_by_the_normal_test():
    """Four items fixed give p = 0.125, with a thousand unchanged items or a thousand and one."""
    n = 1001
    left = _rows(["0" if i < 4 else "1" for i in range(n)])
    metrics = sig.significance(left, _rows(["1"] * n), ok=True)["metrics"]
    assert metrics["score"]["p_value"] == metrics["pass_rate"]["p_value"] == "0.125000"
    assert not metrics["score"]["significant"]
    left = _rows(["0.5"] * n)
    right = _rows(["0.9" if i < 4 else "0.5" for i in range(n)])
    m = sig.significance(left, right, ok=True)["metrics"]["score"]
    assert (m["test"], m["significant"]) == ("permutation", False)
