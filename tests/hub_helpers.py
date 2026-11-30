"""Shared fixtures for the 0.99 hub and score-export tests (offline, in-process nodes)."""

from __future__ import annotations

import json
from pathlib import Path

from opentine.graph import Run, StepKind
from opentine.repository import Repo
from tests.exports_helpers import SEEDS, tine
from tests.key_roles_helpers import pin_roles
from tests.promote_helpers import fingerprint

KEYS = {**SEEDS, "pub": "b1" * 32, "pub2": "b2" * 32, "mod": "d1" * 32, "anyone": "e1" * 32}
AT = "2026-11-29T12:00:00Z"


def fpr(name: str) -> str:
    return fingerprint(KEYS[name])


def node(tmp_path: Path, name: str, *, publishers=("pub",), moderators=("mod",),
         private: bool = False) -> Repo:  # fmt: skip
    """A repository ``tmp_path/name`` whose pinned bundle names these publishers and moderators."""
    repo = Repo.init(tmp_path / name)
    roles = {"scorer": [fpr("scorer")], "optimizer": [fpr("optimizer")],
             "publisher": [fpr(p) for p in publishers],
             "moderator": [fpr(m) for m in moderators]}  # fmt: skip
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path)
    for key, seed in KEYS.items():
        (tmp_path / f"{key}.key").write_bytes(seed.encode("ascii"))
    if private:
        make_private(repo)
    return repo


def make_private(repo: Repo) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from opentine import _project
    from opentine.repository import _project_ref

    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(KEYS["runner"]))
    owner = key.public_key().public_bytes_raw().hex()
    slot = {"role": "primary", "forge": "git", "forge_repo_id": None,
            "upstream_visibility": "private", "locator": {"commitment": _project.commitment("https://forge.invalid/s.git",
                                                        b"s" * 32)},
            "default_branch": "main"}  # fmt: skip
    record = _project.build("secret-project", "t1", owners=[owner], slots=[slot],
                            visibility="private")  # fmt: skip
    _project_ref.write(repo, _project.sign(record, key))


def a_run(repo: Repo, prompt: str = "fix the parser") -> str:
    run = Run(id="r1", model_info="local:m", user_prompt=prompt)
    run.add_step(StepKind.done, {"text": "ok"})
    return repo.put_run(run).run_id


def hub(capsys, *argv: str) -> tuple[int, dict]:
    code, out, err = tine(capsys, "hub", *argv, "--json")
    assert code != 2, err
    return code, json.loads(out) if out.strip() else {}


def list_run(capsys, repo, item, key="pub", *extra):
    return hub(
        capsys,
        "list",
        item,
        "--kind",
        "run",
        "--title",
        "Parser fix",
        "--tag",
        "code",
        "--key",
        f"{key}.key",
        "--at",
        AT,
        "--repo",
        str(repo.path.parent),
        *extra,
    )


def write_feed(capsys, repo, path):
    code, body = hub(capsys, "records", "--repo", str(repo.path.parent), "--output", str(path))
    assert code == 0, body
    return path


def build_index(capsys, repo, *feeds, out=None):
    args = [a for f in feeds for a in ("--feed", str(f))]
    code, body = hub(
        capsys,
        "index",
        "--repo",
        str(repo.path.parent),
        *args,
        *(("--output", str(out)) if out else ()),
    )
    return code, body


__all__ = [
    "AT",
    "KEYS",
    "a_run",
    "fpr",
    "hub",
    "build_index",
    "list_run",
    "make_private",
    "node",
    "write_feed",
]
