"""The paths and the tool text that the search index takes from a run."""

from __future__ import annotations

import pytest

from opentine.core import Run
from opentine.graph import StepKind
from opentine.repository import Repo, _search_index


@pytest.mark.parametrize("unit", ["a", "a-", "a.", "~/"])
def test_folders_are_read_from_the_start_of_a_path_only(unit):
    text = unit * 2_000 + "x/app"
    found = (_search_index._PATH.match(text, at) for at in range(len(text)))
    assert sum(hit is not None and hit[0].endswith("/app") for hit in found) == 1


@pytest.mark.parametrize("unit", ["a", "a-"])
def test_a_long_word_that_is_no_file_name_is_read_once(unit):
    spans = [hit.span() for hit in _search_index._PATH.finditer(unit * 2_000)]
    assert spans == [(0, len(unit) * 2_000)]  # eaten whole, not tried again further in
    assert _search_index.paths_in(unit * 2_000) == set()


@pytest.mark.parametrize(
    ("text", "paths"),
    [
        ('{"path": "src/app/main.py"}', {"src/app/main.py"}),
        ("edit ~/notes/to-do.md, main.py.", {"~/notes/to-do.md", "main.py"}),
        ("a//b/c x~y/z v1.tar.gz", {"b/c", "x~y/z", "v1.tar"}),
        ("foo.tar-gz.x --out=dist/a.whl", {"foo.tar", "-gz.x", "dist/a.whl"}),
        ("a/b/~/ plain words only", {"a/b"}),
    ],
)
def test_paths_found_are_the_same_as_before(text, paths):
    assert _search_index.paths_in(text) == paths


@pytest.mark.skipif(not _search_index.fts5_available(), reason="sqlite3 without FTS5")
def test_tool_text_of_one_run_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(_search_index, "MAX_INDEX_TOOL_TEXT", 200)
    repo = Repo.init(tmp_path / "r")
    run = Run(id="many")
    for i in range(20):
        run.add_step(StepKind.tool, {"n": i}, {"text": "ok"}, tool_info={"name": f"word{i}"})
    _, docs = _search_index.extract(repo, repo.put_run(run).run_id)
    assert 0 < len(docs[1].replace("\n", "")) <= 200
