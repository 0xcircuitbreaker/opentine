"""0.92: ``tine lineage bisect`` and the selector, meta-prompt and reward-fn slots.

Bisect names the first variant on the parent path whose metric regressed, and
fails closed when a record or eval on the path is missing or does not verify.
Swapping a selector, meta prompt or reward function gives another variant id.
"""

from __future__ import annotations

import pytest

from opentine._lineage import record, variant_id
from opentine._lineage_check import check, read_folder
from tests.promote_helpers import AT, PROMOTER, key, make_eval
from tests.test_086_promote_plan import _tine

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")
GOOD = lambda i: i % 10 != 0  # noqa: E731 - 90%
BAD = lambda i: i % 2 == 0  # noqa: E731 - 50%


def _run(n: int) -> str:
    return "run:sha256:" + f"{n + 32:02x}" * 32


def _chain(base, rates) -> tuple:
    """A linear lineage, one variant per rate; returns (folder, variants, eval folders)."""
    lineage, variants, evals, parent = base / "lineage", [], [], []
    for n, passing in enumerate(rates):
        folder = make_eval(base / f"e{n}", _run(n), passing, dataset=f"d{n}")
        row = record(
            key(PROMOTER),
            run=_run(n),
            store=lineage,
            parents=parent,
            at=AT,
            evals=[folder],
            artifacts={"code_tree": "sha256:" + f"{n + 64:02x}" * 32},
        )
        variants.append(row["variant"])
        evals.append(row["evals"][0]["eval"])
        parent = [row["variant"]]
    return lineage, variants, evals


def _bisect(capsys, lineage, good, bad, *extra) -> tuple[int, dict]:
    return _tine(capsys, "lineage", "bisect", good, bad, "--dir", lineage.as_posix(),
                 "--repo", lineage.parent.as_posix(), "--json", *extra)  # fmt: skip


def test_bisect_names_the_first_regressed_variant(tmp_path, capsys):
    lineage, v, _ = _chain(tmp_path, [GOOD, GOOD, BAD, BAD])
    code, row = _bisect(capsys, lineage, v[0], v[3])
    assert code == 0 and row["ok"] and row["first_regressed"] == v[2]
    assert [p["variant"] for p in row["path"]] == v
    assert [p["regressed"] for p in row["path"]] == [False, False, True, True]
    assert row["baseline"] == "0.9"


def test_a_tolerance_absorbs_a_small_drop(tmp_path, capsys):
    lineage, v, _ = _chain(tmp_path, [GOOD, BAD])
    code, row = _bisect(capsys, lineage, v[0], v[1], "--tolerance", "0.5")
    assert code == 0 and row["first_regressed"] is None


def test_a_missing_intermediate_record_fails_closed(tmp_path, capsys):
    lineage, v, _ = _chain(tmp_path, [GOOD, GOOD, BAD])
    (lineage / "variants" / f"{v[1][7:]}.json").unlink()
    code, row = _bisect(capsys, lineage, v[0], v[2])
    assert code == 1 and not row["ok"] and row["first_regressed"] is None
    assert [f["code"] for f in row["findings"]] == ["lineage-bisect.not-ancestor"]


def test_a_missing_intermediate_eval_fails_closed(tmp_path, capsys):
    lineage, v, evals = _chain(tmp_path, [GOOD, GOOD, BAD])
    (lineage / "evals" / f"{evals[1][7:]}.jsonl").unlink()
    code, row = _bisect(capsys, lineage, v[0], v[2])
    assert code == 1 and row["first_regressed"] is None
    codes = {(f["code"], f["variant"]) for f in row["findings"]}
    assert {("lineage-bisect.gap", v[1]), ("lineage-bisect.no-metric", v[1])} <= codes


def test_a_tampered_intermediate_record_fails_closed(tmp_path, capsys):
    lineage, v, _ = _chain(tmp_path, [GOOD, GOOD, BAD])
    path = lineage / "variants" / f"{v[1][7:]}.json"
    path.write_bytes(path.read_bytes().replace(b'"selector": ""', b'"selector": "x"'))
    code, row = _bisect(capsys, lineage, v[0], v[2])
    assert code == 1 and ("lineage-bisect.gap", v[1]) in {
        (f["code"], f["variant"]) for f in row["findings"]
    }


def test_bisect_refuses_a_good_variant_that_is_not_an_ancestor(tmp_path, capsys):
    lineage, v, _ = _chain(tmp_path, [GOOD, BAD])
    code, row = _bisect(capsys, lineage, v[1], v[0])
    assert code == 1 and row["findings"][0]["code"] == "lineage-bisect.not-ancestor"


@pytest.mark.parametrize("slot", ["selector", "meta_prompt", "reward_fn"])
def test_swapping_a_meta_level_artifact_changes_the_variant(tmp_path, slot):
    code = {"code_tree": "sha256:" + "1" * 64}
    one = variant_id({**code, slot: "sha256:" + "2" * 64})
    two = variant_id({**code, slot: "sha256:" + "3" * 64})
    assert len({variant_id(code), one, two}) == 3
    lineage = tmp_path / "lineage"
    row = record(key(PROMOTER), run=_run(0), store=lineage, at=AT,
                 artifacts={**code, slot: "sha256:" + "2" * 64})  # fmt: skip
    assert row["variant"] == one
    assert check(read_folder(lineage), one)["findings"] == []


def test_the_slots_are_cli_flags(tmp_path, capsys):
    signer = tmp_path / "k.key"
    signer.write_text(PROMOTER, encoding="utf-8")
    code, row = _tine(capsys, "lineage", "record", "--repo", tmp_path.as_posix(), "--run",
                      _run(0), "--key", signer.as_posix(), "--code-tree", "sha256:" + "1" * 64,
                      "--selector-artifact", "sha256:" + "2" * 64, "--meta-prompt",
                      "sha256:" + "3" * 64, "--reward-fn", "sha256:" + "4" * 64, "--at", AT,
                      "--json")  # fmt: skip
    assert code == 0 and row["variant"] == variant_id(
        {
            "code_tree": "sha256:" + "1" * 64,
            "selector": "sha256:" + "2" * 64,
            "meta_prompt": "sha256:" + "3" * 64,
            "reward_fn": "sha256:" + "4" * 64,
        }
    )
