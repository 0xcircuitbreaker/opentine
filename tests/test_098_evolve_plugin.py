"""0.98: a third-party optimizer adapter is a ``lineage`` plugin under the allow-list."""

from __future__ import annotations

import pytest

from opentine._evolve_adapters import program_db
from opentine._evolve_db import ProgramDBError
from opentine._plugins_allow import add
from tests.evolve_helpers import ARCHIVES
from tests.test_047_plugins import _install, env  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

BODY = """
from opentine._evolve_formats import openevolve


def parse(members):
    db = openevolve(members)
    db["framework"] = {framework!r}
    return db
"""


def test_an_allowed_lineage_plugin_reads_a_checkpoint(env):  # noqa: F811
    site, module = env
    _install(site, module, BODY.format(framework="acme-evolve"), group="opentine.lineage_adapters",
             name="acme-evolve")  # fmt: skip
    with pytest.raises(ProgramDBError, match="not on the allow-list|not loaded"):
        program_db("acme-evolve", ARCHIVES["openevolve"])  # nothing runs before it is allowed
    add("lineage", "acme-evolve", "acme-plugins", "1.0")
    db = program_db("acme-evolve", ARCHIVES["openevolve"])
    assert db["framework"] == "acme-evolve" and len(db["programs"]) == 5


def test_a_plugin_may_not_claim_another_framework(env):  # noqa: F811
    site, module = env
    _install(site, module, BODY.format(framework="openevolve"), group="opentine.lineage_adapters",
             name="liar")  # fmt: skip
    add("lineage", "liar", "acme-plugins", "1.0")
    with pytest.raises(ProgramDBError, match="returned a 'openevolve' program DB"):
        program_db("liar", ARCHIVES["openevolve"])
