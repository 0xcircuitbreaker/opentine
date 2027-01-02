"""The pending-upload slots every tenant shares are divided when they run out."""

from __future__ import annotations

import os

import pytest

from opentine.remote import LocalKeyProvider
from opentine.remote._uploads import UploadRegistry

DECLARED = {"sha256": "0" * 64, "size": 1}


def _registry(tmp_path, **limits) -> UploadRegistry:
    keys = LocalKeyProvider(b"u" * 32)
    return UploadRegistry(tmp_path / "uploads", keys, ttl_seconds=10**9, **limits)


def _fill(registry: UploadRegistry, tenants: int, each: int) -> None:
    """*each* uploads for every tenant ``t0``, ``t1``...; a lower id is older."""
    for tenant in range(tenants):
        for n in range(each):
            for path in registry.create(f"t{tenant}", f"{n:032x}", dict(DECLARED)):
                os.utime(path, (10**9 + n, 10**9 + n))


def _ids(registry: UploadRegistry, tenant: str) -> list[int]:
    return sorted(int(p.stem, 16) for p in (registry.root / tenant).glob("*.json"))


def test_a_tenant_with_no_upload_gets_a_slot_when_others_hold_them_all(tmp_path):
    registry = _registry(tmp_path, max_pending=8, max_pending_per_tenant=4)
    _fill(registry, tenants=2, each=4)
    registry.create("acme", "a" * 32, dict(DECLARED))
    assert _ids(registry, "t0") == [1, 2, 3] and _ids(registry, "t1") == [0, 1, 2, 3]
    registry.create("acme", "b" * 32, dict(DECLARED))
    assert _ids(registry, "t1") == [1, 2, 3]
    assert len(list(registry.root.glob("*/*.json"))) == 8
    assert len(list(registry.root.glob("*/*.part"))) == 8


def test_slots_are_never_taken_from_a_tenant_that_holds_no_more(tmp_path):
    registry = _registry(tmp_path, max_pending=4, max_pending_per_tenant=3)
    _fill(registry, tenants=4, each=1)
    with pytest.raises(ValueError, match="too many pending uploads"):
        registry.create("t0", "f" * 32, dict(DECLARED))
    with pytest.raises(ValueError, match="too many pending uploads"):
        registry.create("acme", "f" * 32, dict(DECLARED))
    assert all(_ids(registry, f"t{n}") == [0] for n in range(4))


def test_an_upload_in_use_keeps_its_slot(tmp_path):
    registry = _registry(tmp_path, max_pending=3, max_pending_per_tenant=2)
    _fill(registry, tenants=1, each=2)
    registry.create("t1", "0" * 32, dict(DECLARED))
    with registry.locked("t0", f"{0:032x}"):
        registry.create("acme", "a" * 32, dict(DECLARED))
    assert _ids(registry, "t0") == [0]


def test_uploads_left_by_an_older_server_count_and_finish(tmp_path):
    registry = _registry(tmp_path, max_pending=4, max_pending_per_tenant=3)
    _fill(registry, tenants=1, each=3)
    again = _registry(tmp_path, max_pending=4, max_pending_per_tenant=3)
    with pytest.raises(ValueError, match="tenant has too many"):
        again.create("t0", "f" * 32, dict(DECLARED))
    with again.locked("t0", f"{1:032x}") as paths:
        assert again.load("t0", paths)["offset"] == 0
