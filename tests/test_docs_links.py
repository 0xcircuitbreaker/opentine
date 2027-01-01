"""The docs index covers every page, relative links resolve, nothing pins an old release."""

from __future__ import annotations

import re
from pathlib import Path

from opentine import __version__

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
INDEX = DOCS / "README.md"
LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
FENCE = re.compile(r"^(```|~~~)")
PINNED = re.compile(
    r"(?:github\.com/0xcircuitbreaker/opentine/(?:blob|tree)/|"
    r"raw\.githubusercontent\.com/0xcircuitbreaker/opentine/)v(\d+\.\d+\.\d+)"
)
# README.md is the PyPI long description, where relative links do not resolve.
MAIN = re.compile(r"^https://github\.com/0xcircuitbreaker/opentine/(?:blob|tree)/main/")
HREF = re.compile(r"href=\"([^\"]+)\"")
STATED = re.compile(
    r"img\.shields\.io/badge/[^\"\s)]*?-v?(\d+\.\d+\.\d+)-|OpenTine v?(\d+\.\d+\.\d+)"
)


def _prose(path: Path, keep_code: bool = False) -> list[str]:
    """The lines of *path* outside fenced code blocks, inline code removed unless kept."""
    out, fenced = [], False
    for line in path.read_text("utf-8").splitlines():
        if FENCE.match(line.lstrip()):
            fenced = not fenced
            continue
        if fenced:
            out.append("")
        else:
            out.append(line if keep_code else re.sub(r"`[^`]*`", "", line))
    return out


def _slug(heading: str) -> str:
    text = re.sub(r"<[^>]+>", "", heading).strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def _anchors(path: Path) -> set[str]:
    seen: dict[str, int] = {}
    found = set()
    for line in _prose(path, keep_code=True):
        m = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
        if not m:
            continue
        base = _slug(m.group(1))
        n = seen.get(base, 0)
        seen[base] = n + 1
        found.add(base if n == 0 else f"{base}-{n}")
    for line in path.read_text("utf-8").splitlines():
        found.update(re.findall(r"<a\s+(?:name|id)=\"([^\"]+)\"", line))
    return found


def _pages() -> list[Path]:
    return [ROOT / "README.md", *sorted(DOCS.glob("*.md"))]


def _links(path: Path) -> list[str]:
    return [m.group(1) for line in _prose(path) for m in LINK.finditer(line)]


def _readme_links() -> list[str]:
    lines = _prose(ROOT / "README.md")
    return [m.group(1) for line in lines for rx in (LINK, HREF) for m in rx.finditer(line)]


def _broken(path: Path) -> list[str]:
    bad = []
    for target in _links(path):
        if path == ROOT / "README.md" and MAIN.match(target):
            target = MAIN.sub("", target)
        elif re.match(r"^[a-z][a-z0-9+.-]*:", target):
            continue
        file_part, _, anchor = target.partition("#")
        dest = (path.parent / file_part).resolve() if file_part else path
        if not dest.exists():
            bad.append(f"{target} (missing file)")
        elif anchor and dest.suffix == ".md" and anchor not in _anchors(dest):
            bad.append(f"{target} (missing anchor)")
    return bad


def test_every_docs_page_is_listed_in_the_index():
    linked = {(DOCS / t.partition("#")[0]).resolve() for t in _links(INDEX)}
    missing = [p.name for p in sorted(DOCS.glob("*.md")) if p != INDEX and p not in linked]
    assert missing == []


def test_the_readme_links_the_index_and_the_research_loops_section():
    readme = (ROOT / "README.md").read_text("utf-8")
    main = "https://github.com/0xcircuitbreaker/opentine/blob/main/"
    assert f"]({main}docs/README.md)" in readme
    head = readme.split("## Install", 1)[0]
    assert "## Research loops" in head
    assert f"]({main}docs/SELF-IMPROVING-LOOPS.md)" in head


def test_readme_links_are_absolute_so_they_work_on_pypi():
    relative = [t for t in _readme_links() if not re.match(r"^([a-z][a-z0-9+.-]*:|#)", t)]
    assert relative == []


def test_the_readme_states_no_release_other_than_the_current_one():
    text = (ROOT / "README.md").read_text("utf-8")
    stale = [a or b for a, b in STATED.findall(text) if (a or b) != __version__]
    assert stale == []


def test_relative_links_and_anchors_resolve():
    pages = {*_pages(), *DOCS.glob("**/*.md")}
    broken = {p.relative_to(ROOT).as_posix(): b for p in sorted(pages) if (b := _broken(p))}
    assert broken == {}


def _allowed_pins() -> set[str]:
    """The current release, plus the spec version SPEC.md tells readers to cite."""
    cite = re.search(
        r"`docs/SPEC\.md`, version (\d+\.\d+\.\d+)\.", (DOCS / "SPEC.md").read_text("utf-8")
    )
    return {__version__, *([cite.group(1)] if cite else [])}


def test_no_link_pins_a_release_other_than_the_current_one():
    allowed = _allowed_pins()
    stale = [
        f"{p.relative_to(ROOT).as_posix()}: v{v}"
        for p in _pages()
        for v in PINNED.findall(p.read_text("utf-8"))
        if v not in allowed
    ]
    assert stale == []
