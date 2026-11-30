"""Three local feed nodes for the 0.99 verified-results feed tests (no network, no clock).

Every node is a repository whose own owner-signed trust bundle pins the
verdict signer and two witnesses as ``auditor`` keys, and an optimizer key.
Witness timestamps are injected, so nothing reads a wall clock.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

from opentine import _feed
from opentine.kernel import canonical_json
from opentine.repository import Repo
from opentine.repository._attest import attest
from opentine.repository._tlog_cosign import witness_vkey
from tests.issues_helpers import put_run
from tests.key_roles_helpers import pin_roles
from tests.promote_helpers import fingerprint, key

SEEDS = {"verdict": "a1" * 32, "w1": "b1" * 32, "w2": "b2" * 32, "optimizer": "01" * 32,
         "stranger": "51" * 32}  # fmt: skip
STAMP = 1_800_000_000


def roles(**overrides: list[str]) -> dict[str, list[str]]:
    base = {"verdict": [fingerprint(SEEDS["verdict"])],
            "auditor": [fingerprint(SEEDS["w1"]), fingerprint(SEEDS["w2"])],
            "optimizer": [fingerprint(SEEDS["optimizer"])]}  # fmt: skip
    return {**base, **overrides}


def node(base: Path, name: str, held: dict[str, list[str]] | None = None) -> Repo:
    repo = Repo.init(base / name)
    held = roles() if held is None else held
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in held.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path, serial=1)
    return repo


def verdict(repo: Repo, who: str = "verdict", score: str = "0.91", prompt: str = "q") -> str:
    run = put_run(repo, prompt)
    claim = {"dataset": "main", "metric": "pass_rate", "score": score, "task": "refunds"}
    signer = fingerprint(SEEDS[who])
    return attest(repo, run, claim, signer=signer, key=key(SEEDS[who]), algorithm="ed25519")


def vkey(who: str, name: str | None = None) -> str:
    return witness_vkey(
        name or f"example.com/{who}", key(SEEDS[who]).public_key().public_bytes_raw()
    )


def snapshot_bytes(repo: Repo) -> bytes:
    return canonical_json(_feed.snapshot(repo)) + b"\n"


def write(path: Path, data: bytes) -> str:
    path.write_bytes(data)
    return path.as_posix()


def edit(raw: bytes, change) -> bytes:
    data = json.loads(raw)
    change(data)
    return canonical_json(data) + b"\n"


class WsgiOpener:
    """``urlopen`` for a WSGI app in this process: a URL source with no socket."""

    def __init__(self, app, token: str = "admin-token") -> None:
        self.app, self.token = app, token

    def __call__(self, request, timeout=None):
        from tests._auth_helpers import call

        path = request.full_url.split("://", 1)[1].split("/", 1)[1]
        status, _, body = call(self.app, request.get_method(), "/" + path, raw=request.data,
                               token=self.token)  # fmt: skip
        if status != 200:
            raise OSError(f"HTTP {status}")
        return io.BytesIO(body)


__all__ = ["SEEDS", "STAMP", "WsgiOpener", "edit", "node", "published", "roles", "snapshot_bytes",
           "verdict",
           "vkey", "write"]  # fmt: skip


def published(path: Path, out: Path) -> str:
    """A feed in the repository at *path* holding one verdict; its snapshot at *out*."""
    repo = Repo.open(path)
    run = put_run(repo, "feed")
    signer = key("ab" * 32)
    oid = attest(repo, run, {"score": "1"}, signer=fingerprint("ab" * 32), key=signer,
                 algorithm="ed25519")  # fmt: skip
    _feed.publish(repo, [oid])
    out.write_bytes(snapshot_bytes(repo))
    return oid
