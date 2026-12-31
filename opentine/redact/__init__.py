"""Internal redaction helpers (public API lives in opentine.redaction)."""

from importlib import import_module as _import_module

#: Submodules ``import opentine`` used to load, so ``opentine.redact.b64`` still works.
_SUBMODULES = frozenset(
    "b64 checks edits extra fields flags forms json_parse json_scan memo names obfuscated "
    "padding pem ppk shapes strings_scan survive tails".split()
)


def __getattr__(name: str) -> object:
    if name in _SUBMODULES:
        return _import_module(f"opentine.redact.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
