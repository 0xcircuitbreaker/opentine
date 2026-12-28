"""Type names shared by the promotion checks."""

from __future__ import annotations

from typing import Any, TypeAlias

#: A JSON object: a policy, a claim, a plan.
Json: TypeAlias = dict[str, Any]
#: Refusals or advisories: ``{"code", "detail"}`` rows.
Rows: TypeAlias = list[dict[str, str]]
#: ``(refusals, advisories)``.
Findings: TypeAlias = tuple[Rows, Rows]
#: ``(refusals, advisories, evidence)``; evidence is signed into the decision.
Evidenced: TypeAlias = tuple[Rows, Rows, Json | None]
