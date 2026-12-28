"""A malformed TINEPACK3, 4 or 5 manifest is a ``KernelError``, in every reader alike."""

from __future__ import annotations

import base64
import json

import pytest

from opentine import _codec
from opentine.kernel import KernelError
from opentine.repository.pack import inspect_pack
from tests import pack_shape_cases as cases

pytestmark = pytest.mark.skipif(not _codec.available("zstd"), reason="zstd not installed")
ROWS = json.loads(cases.PATH.read_text("utf-8"))


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r["name"])
def test_each_pack_is_read_or_refused(row):
    pack = base64.b64decode(row["pack"])
    if row["ok"]:
        assert inspect_pack(pack)[1:] == ([(cases.OBJECT.oid, cases.RAW)], [])
    else:
        with pytest.raises(KernelError):
            inspect_pack(pack)


def test_the_file_holds_every_case():
    assert {r["name"]: r["ok"] for r in ROWS} == {k: ok for k, (_, ok) in cases.cases().items()}
