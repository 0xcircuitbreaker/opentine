"""0.97: signed harness-sensitivity A/B records over committed seeds."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opentine import _experiment as exp
from opentine import _harness_ab as ab
from opentine import cli
from opentine import schemas as _schemas
from opentine.repository import Repo
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.promote_helpers import fingerprint, key, write_key

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

FIX = Path(__file__).parent / "fixtures" / "harness_ab"
AT = "2027-04-02T10:00:00Z"
SEEDS = {"scorer": "b5" * 32, "optimizer": "05" * 32, "stranger": "55" * 32}


def _spec(name: str) -> str:
    return f"{(FIX / name).as_posix()}:score"


OLD, NEW = _spec("old_harness.py"), _spec("new_harness.py")


def _world(tmp_path: Path, monkeypatch) -> Repo:
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    roles = {r: [fingerprint(SEEDS[r])] for r in ("scorer", "optimizer")}
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path)
    for who, seed in SEEDS.items():
        write_key(tmp_path / f"{who}.key", seed)
    return repo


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


def _ab(capsys, tmp_path, who: str = "scorer", out: str = "ab.json") -> tuple[int, dict]:
    return _tine(capsys, "study", "experiment", "ab", "--harness", OLD, NEW, "--eval",
                 (FIX / "eval.json").as_posix(), "--key", f"{who}.key", "--repo", "r",
                 "--out", out, "--at", AT, "--json")  # fmt: skip


def _check(capsys, path: str = "ab.json", *extra: str) -> tuple[int, dict]:
    return _tine(capsys, "study", "experiment", "check", path, "--repo", "r", *extra, "--json")


def _full(capsys, path: str = "ab.json") -> tuple[int, dict]:
    return _check(capsys, path, "--eval", (FIX / "eval.json").as_posix(), "--harness", OLD, NEW)


def _codes(body: dict) -> set[str]:
    return {f["code"] for f in body["findings"]}


def _resign(tmp_path: Path, doc: dict, who: str = "scorer") -> None:
    signed = ab.sign(doc, key(SEEDS[who]), at=AT)
    (tmp_path / "ab.json").write_bytes(exp.dump(signed))


def test_the_fixture_gives_the_same_delta_on_every_committed_seed(tmp_path, monkeypatch, capsys):
    _world(tmp_path, monkeypatch)
    code, body = _ab(capsys, tmp_path)
    assert code == 0, body
    record = body["record"]
    assert record["seeds"] == [11, 12, 13]  # the eval's committed seeds
    assert [r["seed"] for r in record["rows"]] == [11, 12, 13]
    assert {r["delta"] for r in record["rows"]} == {"0.100000"}
    assert record["delta"] == "0.100000"
    assert record["interval"] == {"low": "0.100000", "high": "0.100000"}
    assert record["signer"] == fingerprint(SEEDS["scorer"])
    assert record["old"]["digest"] == ab.file_digest(FIX / "old_harness.py")
    code, checked = _full(capsys)
    assert code == 0 and checked["ok"] and checked["kind"] == "harness-ab", checked
    again = json.loads((tmp_path / "ab.json").read_bytes())
    assert ab.run(OLD, NEW, FIX / "eval.json")["rows"] == again["rows"]  # reproducible


def test_default_seeds_are_three_when_the_eval_commits_none(tmp_path):
    (tmp_path / "e.json").write_bytes(b'{"tasks": ["a", "b"]}\n')
    assert ab.run(OLD, NEW, tmp_path / "e.json")["seeds"] == [0, 1, 2]


@pytest.mark.parametrize("who", ["optimizer", "stranger"])
def test_only_a_pinned_non_optimizer_key_signs(tmp_path, monkeypatch, capsys, who):
    _world(tmp_path, monkeypatch)
    code, body = _ab(capsys, tmp_path, who)
    assert code != 0 and not (tmp_path / "ab.json").exists()
    assert "optimizer" in body["error"]["message"]


def test_an_optimizer_signed_record_fails_the_check(tmp_path, monkeypatch, capsys):
    _world(tmp_path, monkeypatch)
    _resign(tmp_path, ab.run(OLD, NEW, FIX / "eval.json"), "optimizer")
    code, body = _full(capsys)
    assert code == 1 and "fail:experiment.key-separation" in _codes(body)
    _resign(tmp_path, ab.run(OLD, NEW, FIX / "eval.json"), "stranger")
    code, body = _full(capsys)
    assert code == 1 and _codes(body) == {"fail:experiment.ab-signer-unpinned"}


def test_without_a_pinned_trust_bundle_the_check_fails_closed(tmp_path, monkeypatch, capsys):
    _world(tmp_path, monkeypatch)
    assert _ab(capsys, tmp_path)[0] == 0
    (tmp_path / "r" / ".tine" / "trust-bundle.note").unlink()
    code, body = _full(capsys)
    assert code == 1 and "fail:experiment.ab-signer-unpinned" in _codes(body)


def test_cherry_picked_missing_and_extra_seeds_are_refused(tmp_path, monkeypatch, capsys):
    _world(tmp_path, monkeypatch)
    honest = ab.run(OLD, NEW, FIX / "eval.json")
    picked = {**honest, "rows": honest["rows"][:2], "seeds": [11, 12]}
    picked["delta"], picked["interval"] = ab.summarise(picked["rows"])
    _resign(tmp_path, picked)
    code, body = _full(capsys)
    assert code == 1 and _codes(body) == {"fail:experiment.ab-seeds"}
    extra = {**honest, "rows": [*honest["rows"], {**honest["rows"][0], "seed": 99}]}
    _resign(tmp_path, extra)
    code, body = _full(capsys)
    assert code == 1 and "fail:experiment.ab-seeds" in _codes(body)
    swapped = {**honest, "rows": [{**r, "seed": r["seed"] + 100} for r in honest["rows"]]}
    _resign(tmp_path, swapped)
    rows = {f["row"] for f in _full(capsys)[1]["findings"]}
    assert {"11", "111"} <= rows


def test_edited_scores_and_deltas_are_recomputed(tmp_path, monkeypatch, capsys):
    _world(tmp_path, monkeypatch)
    honest = ab.run(OLD, NEW, FIX / "eval.json")
    bumped = {**honest, "delta": "0.200000"}
    _resign(tmp_path, bumped)
    assert _codes(_full(capsys)[1]) == {"fail:experiment.ab-delta-mismatch"}
    row = {**honest["rows"][0], "new": "1.000000"}
    _resign(tmp_path, {**honest, "rows": [row, *honest["rows"][1:]]})
    found = _full(capsys)[1]["findings"]
    assert {f["code"] for f in found} == {"fail:experiment.ab-delta-mismatch"}
    _resign(tmp_path, honest)
    doc = json.loads((tmp_path / "ab.json").read_bytes())
    doc["rows"][0]["old"] = "0.000000"  # edited after signing
    (tmp_path / "ab.json").write_bytes(exp.dump(doc))
    assert "fail:experiment.bad-signature" in _codes(_full(capsys)[1])


def test_mismatched_or_missing_harness_and_eval_are_refused(tmp_path, monkeypatch, capsys):
    _world(tmp_path, monkeypatch)
    assert _ab(capsys, tmp_path)[0] == 0
    code, body = _check(capsys)
    assert code == 1
    assert _codes(body) == {"fail:experiment.ab-eval-missing", "fail:experiment.ab-harness-missing"}
    code, body = _check(capsys, "ab.json", "--eval", (FIX / "eval.json").as_posix(),
                        "--harness", NEW, OLD)  # fmt: skip
    assert code == 1 and _codes(body) == {"fail:experiment.ab-harness-mismatch"}
    (tmp_path / "other.json").write_bytes((FIX / "eval.json").read_bytes() + b"\n")
    code, body = _check(capsys, "ab.json", "--eval", "other.json", "--harness", OLD, NEW)
    assert code == 1 and _codes(body) == {"fail:experiment.ab-eval-mismatch"}


def test_a_harness_is_a_python_file_and_scores_are_bounded(tmp_path):
    with pytest.raises(ValueError, match=r"FILE\.py:FUNC"):
        ab.harness_file("some.module:score")
    for bad in (1.5, -0.1, True, "nan", None):
        with pytest.raises(ValueError):
            ab.score(bad)
    assert ab.score(0.25) == "0.250000"
