"""Human-facing labels shorten v3 ``type:sha256:<hex>`` ids with ``short_id``."""

from __future__ import annotations

from types import SimpleNamespace

from opentine._evidence_report import render_html
from opentine._mixed_check import check
from opentine._mixed_replay import run_mixed
from opentine._view_html import render_run
from opentine.core import RunStatus, StepKind
from tests.mixed_replay_helpers import FIXED, incident
from tests.test_mixed_replay import SERVE, _forge

DIGEST = "0123456789abcdef" * 4


class _V3:
    """A run or step read through its v3 oid."""

    def __init__(self, inner, kind):
        self._inner = inner
        self.id = f"{kind}:sha256:{inner.id}"

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _step():
    return SimpleNamespace(
        id=f"step:sha256:{DIGEST}", kind=StepKind.tool, model_info="", provider="",
        tool_info={}, inputs={"name": "t", "arguments": {}}, outputs={}, usage={},
        error=None, duration=0,
    )  # fmt: skip


def test_the_view_page_labels_carry_digest_characters():
    run = SimpleNamespace(
        id=f"run:sha256:{DIGEST}", metadata={}, model_info="m", steps=[_step()],
        status=RunStatus.completed, created_at=0.0, total_duration=0.0, total_tokens=0,
        system_prompt="", user_prompt="",
    )  # fmt: skip
    page = render_run(run, cost="-")
    assert f"<title>tine run {DIGEST[:12]}</title>" in page
    assert f"<code>{DIGEST[:12]}</code>" in page


def test_the_evidence_report_title_carries_digest_characters():
    doc = {"run_id": f"run:sha256:{DIGEST}", "source": "x", "verify": {"ok": True},
           "timeline": [], "schema": "s"}  # fmt: skip
    assert f"<title>tine evidence {DIGEST[:12]}</title>" in render_html(doc)


def test_mixed_check_findings_name_v3_steps_by_digest(tmp_path):
    source = incident(tmp_path / "source.tine")
    mixed = run_mixed(source, FIXED, SERVE)
    index = next(i for i, s in enumerate(mixed.steps) if s.kind == StepKind.tool)
    forged = _forge(mixed, index, changes=lambda f: {"tool_info": {"name": "prices"}})
    v3 = SimpleNamespace(
        **{k: getattr(forged, k) for k in ("metadata", "status")},
        id=forged.id, steps=[_V3(s, "step") for s in forged.steps],
    )  # fmt: skip
    problems = check(v3, source)
    label = forged.steps[index].id[:12]
    assert any(p.startswith(f"{label}: ") for p in problems), problems
    assert not any(p.startswith("step:sha25") for p in problems), problems
