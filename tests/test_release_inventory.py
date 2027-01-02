"""Release archives must match their explicit source and wheel inventories."""

from __future__ import annotations

import hashlib
import io
import json
import random
import string
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

from scripts.check_release_inventory import (
    InventoryError,
    check_sdist,
    check_wheel,
    release_artifacts,
)
from scripts.release_contents import key_kind, made_up, private_name


def _sdist(path: Path, names: tuple[str, ...], body: bytes = b"content") -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name in names:
            member = tarfile.TarInfo(f"opentine-0.3.0/{name}")
            member.size = len(body)
            archive.addfile(member, io.BytesIO(body))


def _wheel(path: Path, names: tuple[str, ...], body: bytes = b"content") -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for name in names:
            archive.writestr(name, body)


def test_sdist_inventory_rejects_untracked_local_state(tmp_path: Path):
    path = tmp_path / "opentine-0.3.0.tar.gz"
    expected = {"README.md"}
    _sdist(path, ("README.md", "PKG-INFO"))
    check_sdist(path, expected, "opentine", "0.3.0")

    _sdist(path, ("README.md", "PKG-INFO", ".claude/settings.local.json"))
    with pytest.raises(InventoryError, match=r"\.claude/settings\.local\.json"):
        check_sdist(path, expected, "opentine", "0.3.0")


def test_sdist_leaves_out_the_typescript_verifier_and_only_it(tmp_path: Path):
    """ts/ is its own npm package: tracked, never shipped in the Python sdist."""
    path = tmp_path / "opentine-0.3.0.tar.gz"
    tracked = {"README.md", "ts/verifier/package.json", "ts/verifier/src/cli.ts"}
    source = {name: hashlib.sha256(b"content").digest() for name in tracked}
    _sdist(path, ("README.md", "PKG-INFO"))
    check_sdist(path, tracked, "opentine", "0.3.0", source_hashes=source)

    _sdist(path, ("README.md", "PKG-INFO", "ts/verifier/package.json"))
    with pytest.raises(InventoryError, match=r"unexpected: ts/verifier/package\.json"):
        check_sdist(path, tracked, "opentine", "0.3.0")

    # the exclusion is the ts/ tree, not any path that merely starts with "ts"
    _sdist(path, ("README.md", "PKG-INFO"))
    with pytest.raises(InventoryError, match="missing: tsconfig.json"):
        check_sdist(path, tracked | {"tsconfig.json"}, "opentine", "0.3.0")


def test_sdist_exclusions_agree_with_the_hatch_build_config():
    import tomllib

    from scripts.check_release_inventory import SDIST_EXCLUDED_PREFIXES

    root = Path(__file__).resolve().parents[1]
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    sdist = data["tool"]["hatch"]["build"]["targets"]["sdist"]
    assert sorted(sdist.get("exclude", [])) == sorted(
        "/" + prefix.rstrip("/") for prefix in SDIST_EXCLUDED_PREFIXES
    )
    included = [item.lstrip("/") for item in sdist["include"]]
    assert not any(item.startswith(SDIST_EXCLUDED_PREFIXES) for item in included)


def test_wheel_inventory_is_package_only_and_exact(tmp_path: Path):
    path = tmp_path / "opentine-0.3.0-py3-none-any.whl"
    dist = "opentine-0.3.0.dist-info"
    generated = (
        f"{dist}/METADATA",
        f"{dist}/RECORD",
        f"{dist}/WHEEL",
        f"{dist}/entry_points.txt",
        f"{dist}/licenses/LICENSE",
    )
    _wheel(path, ("opentine/__init__.py", *generated))
    check_wheel(path, {"opentine/__init__.py", "tests/test_hidden.py"}, "opentine", "0.3.0")

    _wheel(path, ("opentine/__init__.py", "tests/test_hidden.py", *generated))
    with pytest.raises(InventoryError, match="unexpected: tests/test_hidden.py"):
        check_wheel(path, {"opentine/__init__.py"}, "opentine", "0.3.0")


def test_release_artifacts_accepts_a_directory_and_requires_the_pair(tmp_path: Path):
    wheel = tmp_path / "opentine-0.3.0-py3-none-any.whl"
    sdist = tmp_path / "opentine-0.3.0.tar.gz"
    wheel.touch()
    sdist.touch()
    assert release_artifacts([tmp_path]) == [sdist, wheel]

    second = tmp_path / "opentine-0.3.0-py3-none-win_amd64.whl"
    second.touch()
    with pytest.raises(InventoryError, match="exactly one wheel and one sdist"):
        release_artifacts([tmp_path])


def test_sdist_content_must_match_reviewed_source(tmp_path: Path):
    path = tmp_path / "opentine-0.3.0.tar.gz"
    expected = {"README.md"}
    reviewed = {"README.md": hashlib.sha256(b"content").digest()}
    _sdist(path, ("README.md", "PKG-INFO"))
    check_sdist(path, expected, "opentine", "0.3.0", source_hashes=reviewed)

    _sdist(path, ("README.md", "PKG-INFO"), b"altered")
    with pytest.raises(InventoryError, match="sdist content differs from source: README.md"):
        check_sdist(path, expected, "opentine", "0.3.0", source_hashes=reviewed)


def test_wheel_package_content_must_match_validated_sdist(tmp_path: Path):
    path = tmp_path / "opentine-0.3.0-py3-none-any.whl"
    dist = "opentine-0.3.0.dist-info"
    names = (
        "opentine/__init__.py",
        f"{dist}/METADATA",
        f"{dist}/RECORD",
        f"{dist}/WHEEL",
        f"{dist}/entry_points.txt",
        f"{dist}/licenses/LICENSE",
    )
    source = {"opentine/__init__.py": hashlib.sha256(b"content").digest()}
    tracked = {"opentine/__init__.py"}
    _wheel(path, names)
    check_wheel(path, tracked, "opentine", "0.3.0", sdist_hashes=source)

    _wheel(path, names, b"altered")
    with pytest.raises(
        InventoryError,
        match=r"wheel content differs from sdist: opentine/__init__\.py",
    ):
        check_wheel(path, tracked, "opentine", "0.3.0", sdist_hashes=source)


def test_py_typed_marker_ships_so_the_typed_api_stays_visible():
    """PEP 561: without opentine/py.typed, type checkers treat the whole package
    as untyped and drop every annotation the public API carries. The inventory
    gate proves a *tracked* marker reaches the wheel, but a deletion drops it
    from both the tree and the wheel unnoticed (the two stay equal). Assert the
    marker exists so the typed surface cannot silently regress."""
    marker = Path(__file__).resolve().parents[1] / "opentine" / "py.typed"
    assert marker.is_file(), "opentine/py.typed is missing; the package would ship as untyped"


def test_every_tracked_compat_fixture_is_force_included_in_the_sdist():
    """The compat fixtures live under a directory with its own .gitignore, which
    makes hatchling drop them from the sdist unless they are named in the sdist
    ``artifacts`` key — even though git tracks them. That gap would ship a
    release whose backwards-compat gate cannot run. Hold every tracked file
    under tests/fixtures/compat/ to the artifacts globs, so a future
    ``vX_Y_Z/`` fixture set added without the include is caught here rather
    than by a red CI leg."""
    import os
    import shutil
    import subprocess
    import tomllib

    import pathspec

    root = Path(__file__).resolve().parents[1]

    # The shipped suite must be green without git and from an unpacked sdist,
    # which has no .git (or is unpacked inside an unrelated repo, where git would
    # answer about the wrong tree). Enumerating the tracked set is only
    # meaningful from THIS checkout's root, so skip otherwise. CI always runs
    # from a real checkout, where this asserts for real.
    if shutil.which("git") is None:
        pytest.skip("git is required to enumerate tracked compat fixtures")
    top = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--show-toplevel"], capture_output=True
    )
    try:
        at_root = top.returncode == 0 and os.path.samefile(top.stdout.decode().strip(), root)
    except OSError:
        at_root = False
    if not at_root:
        pytest.skip("not this git checkout's root (unpacked sdist); CI validates from a checkout")

    listed = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "tests/fixtures/compat"],
        capture_output=True,
    ).stdout
    # Only *.tine files are dropped: the repository fixture's non-.tine internals
    # (config.json, objects/*, refs/*) ship via the plain /tests include.
    tracked = [
        name for name in listed.decode("utf-8").split("\0") if name and name.endswith(".tine")
    ]
    assert tracked, "expected committed *.tine compat fixtures under tests/fixtures/compat/"

    config = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    artifacts = config["tool"]["hatch"]["build"]["targets"]["sdist"].get("artifacts", [])
    spec = pathspec.PathSpec.from_lines("gitwildmatch", artifacts)
    missing = [name for name in tracked if not spec.match_file(name)]
    assert not missing, (
        f"tracked .tine fixtures not force-included in [tool.hatch.build.targets.sdist] "
        f"artifacts, so they will be dropped from the sdist: {missing}"
    )


def _random_key(prefix: str) -> str:
    """A key of the provider's shape, made here so that no file holds one."""
    alphabet = string.ascii_letters + string.digits
    return prefix + "".join(random.Random(11).choices(alphabet, k=64))


@pytest.mark.parametrize("name", [
    ".claude/settings.local.json", "docs/.Codex/a", ".env", ".env.local", "a/.ENV.production",
    "deploy/id_rsa", "id_ed25519", ".github/hooks/a.json", ".config/fish/config.fish",
    "opentine.code-workspace",
])  # fmt: skip
def test_settings_folders_are_refused_even_when_tracked(tmp_path: Path, name: str):
    path = tmp_path / "opentine-0.3.0.tar.gz"
    _sdist(path, (name, "PKG-INFO"))
    with pytest.raises(InventoryError, match="private content: .*settings or logins"):
        check_sdist(path, {name}, "opentine", "0.3.0")

    wheel = tmp_path / "opentine-0.3.0-py3-none-any.whl"
    _wheel(wheel, (f"opentine/{name}",))
    with pytest.raises(InventoryError, match="private content: .*settings or logins"):
        check_wheel(wheel, {f"opentine/{name}"}, "opentine", "0.3.0")


@pytest.mark.parametrize(
    ("prefix", "kind"),
    [("sk-kimi-", "Kimi"), ("sk-ant-api03-", "Anthropic"), ("sk-proj-", "OpenAI"), ("hf_", "Hug")],
)
def test_provider_keys_are_refused_and_never_shown(tmp_path: Path, prefix: str, kind: str):
    key = _random_key(prefix)
    body = f'"env": "API_KEY={key}"'.encode()
    path = tmp_path / "opentine-0.3.0.tar.gz"
    _sdist(path, ("README.md", "PKG-INFO"), body)
    with pytest.raises(InventoryError, match=f"README.md: holds what .* real {kind}") as sdist:
        check_sdist(path, {"README.md"}, "opentine", "0.3.0")

    wheel = tmp_path / "opentine-0.3.0-py3-none-any.whl"
    _wheel(wheel, ("opentine/a.py",), body)
    with pytest.raises(InventoryError, match=f"opentine/a.py: holds what .* real {kind}") as whl:
        check_wheel(wheel, {"opentine/a.py"}, "opentine", "0.3.0")
    assert key[:20] not in str(sdist.value) + str(whl.value)


def test_names_that_only_look_private_pass():
    for name in (".env.example", ".github/workflows/ci.yml", "id_rsa.py", "hooks/a.json", "env.py"):
        assert private_name(tuple(name.split("/"))) is None


@pytest.mark.parametrize(
    "wrap",
    [
        lambda key: json.dumps({"log": f"my key:\n{key}"}).encode(),
        lambda key: json.dumps(f"a\t{key}").encode(),
        lambda key: json.dumps(json.dumps(f"a\r{key}\n")).encode(),
        lambda key: json.dumps(f"\u00e9{key}").encode(),
        lambda key: f"b'a\\x00{key}'".encode(),
        lambda key: f"?next=%3D{key}".encode(),
        lambda key: f"API_KEY={key}\n".encode("utf-16"),
        lambda key: f"\u00e9 = \u201c{key}\u201d".encode("utf-16-le"),
        lambda key: f"API_KEY={key}\r\n".encode("utf-16-be"),
        lambda key: key.encode("utf-32"),
        lambda key: b"\x89PNG\0\0\1" + key.encode("utf-16-le"),
    ],
    ids=[
        "newline",
        "tab",
        "nested",
        "unicode",
        "repr",
        "url",
        "utf-16",
        "le",
        "be",
        "utf-32",
        "binary",
    ],
)
def test_a_key_is_found_after_an_escape_and_in_wide_text(wrap):
    assert key_kind(wrap(_random_key("sk-kimi-"))) == "Kimi"
    assert key_kind(wrap("sk-kimi-FAKE" + "x7Qz" * 9)) is None


def test_made_up_keys_in_tests_and_docs_pass():
    for key in ("sk-kimi-FAKE" + "x7Qz" * 9, "sk-proj-" + "a1b2c3d4e5f6", "sk-test-never-in-a-log"):
        assert made_up(key), key


@pytest.mark.parametrize(
    ("prefix", "extra", "length"),
    [("sk-", "", 48), ("sk-ant-api03-", "-_", 93), ("AIza", "-_", 35), ("glpat-", "-_", 20)],
)
def test_a_generated_key_hardly_ever_looks_made_up(prefix: str, extra: str, length: int):
    generated = random.Random(3)
    alphabet = string.ascii_letters + string.digits + extra
    keys = (prefix + "".join(generated.choices(alphabet, k=length)) for _ in range(4_000))
    assert sum(made_up(key) for key in keys) <= 4


def test_no_tracked_file_of_the_release_holds_private_content():
    from scripts.check_release_inventory import ROOT, _private_content, _tracked, sdist_expected

    try:
        tracked = _tracked()
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("needs the git checkout")
    names = [n for n in sdist_expected(tracked) if (ROOT / n).is_file()]
    found = [_private_content(n, tuple(n.split("/")), (ROOT / n).read_bytes()) for n in names]
    assert len(names) > 1_000 and [problem for problem in found if problem] == []
