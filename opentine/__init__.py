"""opentine — local-first provenance for agent runs.

A public name is imported from its module when it is first read (PEP 562), so
``import opentine`` loads only what every process needs.
"""

from importlib import import_module as _import_module
from typing import TYPE_CHECKING

import opentine._fips_shim  # noqa: F401  (before anything imports httpx)
import opentine._trace  # noqa: F401  (the opentine logger hierarchy and its NullHandler)
from opentine._version import __version__

if TYPE_CHECKING:
    from opentine.core import (
        FORMAT_VERSION,
        Agent,
        BillingResult,
        Budget,
        BudgetBreach,
        BudgetExceeded,
        CostBreakdown,
        FieldDelta,
        Graph,
        IntegrityResult,
        Model,
        PricingCatalog,
        Query,
        QueryError,
        RateCard,
        Recorder,
        Repo,
        Run,
        RunDiff,
        RunIndex,
        RunStatus,
        SignatureError,
        SignatureResult,
        Step,
        StepChange,
        StepKind,
        TraceEvent,
        Usage,
        parse_query,
        short_id,
        sign_artifact,
        step_id,
        to_otel_genai,
        to_otel_genai_document,
        verify_artifact,
    )
    from opentine.migrations import MigrationError, migrate_dict
    from opentine.tools import tool_schema

#: Where each lazy name of ``__all__`` comes from.
_EXPORTS = {
    "runtime": "Agent Model",
    "billing": "BillingResult PricingCatalog RateCard Usage",
    "budget": "Budget BudgetBreach BudgetExceeded CostBreakdown",
    "graph": (
        "FORMAT_VERSION FieldDelta Graph IntegrityResult Run RunDiff RunStatus Step "
        "StepChange StepKind short_id step_id"
    ),
    "index": "Query QueryError RunIndex parse_query",
    "migrations": "MigrationError migrate_dict",
    "repo": "Repo",
    "signing": "SignatureError SignatureResult sign_artifact verify_artifact",
    "tools": "tool_schema",
    "trace": "Recorder TraceEvent to_otel_genai to_otel_genai_document",
}
_HOME = {name: module for module, names in _EXPORTS.items() for name in names.split()}
#: Submodules that ``import opentine`` alone used to load, so ``opentine.trace`` still works.
_SUBMODULES = frozenset(
    "attest_signing autosave billing budget cache core graph index kernel migrations policies "
    "redact redaction repo repository runtime signing tools trace".split()
)


if not TYPE_CHECKING:  # a type checker must still refuse a name that does not exist

    def __getattr__(name: str) -> object:
        if name in _SUBMODULES:
            return _import_module(f"opentine.{name}")
        if name not in _HOME:
            raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
        value = globals()[name] = getattr(_import_module(f"opentine.{_HOME[name]}"), name)
        return value


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__, *_SUBMODULES})


__all__ = [
    "FORMAT_VERSION",
    "Agent",
    "BillingResult",
    "Budget",
    "BudgetBreach",
    "BudgetExceeded",
    "CostBreakdown",
    "FieldDelta",
    "Graph",
    "IntegrityResult",
    "MigrationError",
    "Model",
    "PricingCatalog",
    "Query",
    "QueryError",
    "RateCard",
    "Recorder",
    "Repo",
    "Run",
    "RunDiff",
    "RunIndex",
    "RunStatus",
    "SignatureError",
    "SignatureResult",
    "Step",
    "StepChange",
    "StepKind",
    "TraceEvent",
    "Usage",
    "__version__",
    "migrate_dict",
    "parse_query",
    "short_id",
    "sign_artifact",
    "step_id",
    "to_otel_genai",
    "to_otel_genai_document",
    "tool_schema",
    "verify_artifact",
]
