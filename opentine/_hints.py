"""Types that annotations name but whose modules must not be imported with the class.

Write ``-> _hints.SearchResult``. A type checker follows the imports below; at run time
the name is imported when something resolves the annotation, so
``typing.get_type_hints`` works. An import under ``TYPE_CHECKING`` in the annotated
module itself would raise ``NameError`` there, and ``opentine.tool_schema``, which
resolves the annotations of any function, would call every parameter a string.
"""

from importlib import import_module as _import_module
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from opentine._graph_types import IntegrityResult as IntegrityResult
    from opentine._graph_types import RunDiff as RunDiff
    from opentine.graph import Run as Run
    from opentine.repository import Repo as Repo
    from opentine.repository.client import TransferResult as TransferResult
    from opentine.repository.ops import LogEntry as LogEntry
    from opentine.repository.ops import SemanticDiff as SemanticDiff
    from opentine.repository.pack import PackResult as PackResult
    from opentine.repository.runs import RunObjectResult as RunObjectResult
    from opentine.repository.search import SearchResult as SearchResult
    from opentine.repository.verify import FsckResult as FsckResult
    from opentine.signing import SignatureResult as SignatureResult
else:
    _HOME = {
        "FsckResult": "repository.verify",
        "IntegrityResult": "_graph_types",
        "LogEntry": "repository.ops",
        "PackResult": "repository.pack",
        "Repo": "repository",
        "Run": "graph",
        "RunDiff": "_graph_types",
        "RunObjectResult": "repository.runs",
        "SearchResult": "repository.search",
        "SemanticDiff": "repository.ops",
        "SignatureResult": "signing",
        "TransferResult": "repository.client",
    }

    def __getattr__(name: str) -> object:
        if name not in _HOME:
            raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
        return getattr(_import_module(f"opentine.{_HOME[name]}"), name)
