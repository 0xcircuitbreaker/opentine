"""Fail CI on a name in ``opentine/`` or ``scripts/`` that nothing uses.

vulture (confidence 60) reads the package, the scripts and the tests. A private
module's ``__all__`` is not a use, so it is blanked first. Attributes are not checked:
nearly every one it reports is set for the standard library (``close_connection``).
Code only a test uses is not reported. What is reached some other way is in
:data:`ALLOWED`, with the reason; an entry that matches nothing fails too.
"""

from __future__ import annotations

import ast
import sys
from fnmatch import fnmatchcase
from pathlib import Path

from vulture import Vulture

ROOT = Path(__file__).resolve().parents[1]
CONFIDENCE = 60
#: Registered by a decorator, so called by whoever holds the registry.
DECORATORS = ["@mcp.tool", "@mcp.resource", "@register", "@_hook_turns.register"]
#: ``FILE:NAME`` (either may be a pattern) -> what reaches it.
ALLOWED = {
    "opentine/*:__getattr__": "Python calls it for a name a module does not define (PEP 562)",
    "opentine/__init__.py:__dir__": "dir() calls it",
    "opentine/_record_proxy.py:do_*": "http.server calls the method named after the request",
    "opentine/_ui_server.py:do_*": "http.server calls it, as above",
    "opentine/mcp/proxy_http.py:do_*": "http.server calls it, as above",
    "opentine/_otlp_http.py:server_version": "http.server reads it",
    "opentine/_ui_server.py:server_version": "http.server reads it",
    "opentine/_ui_server.py:sys_version": "http.server reads it",
    "opentine/remote/_http_server.py:request_queue_size": "socketserver reads it",
    "opentine/tools/_html.py:handle_*": "html.parser calls it",
    "opentine/_tuf_fetch.py:redirect_request": "urllib.request calls it",
    "opentine/_tuf_fetch.py:https_open": "urllib.request calls it",
    "opentine/_inspect_hook.py:on_*": "Inspect AI calls its hooks by name",
    "opentine/integrations/langchain.py:on_*": "LangChain calls its callbacks by name",
    "opentine/integrations/_lc_base.py:ignore_*": "LangChain reads it from a callback handler",
    "opentine/integrations/_lc_base.py:run_inline": "LangChain reads it from a callback handler",
    "scripts/win_fs_sim.py:pytest_configure": "pytest calls it (the script is a plugin)",
    "opentine/_otlp_collect.py:add_spans": "_otlp_http and _otlp_grpc look the route up by name",
    "opentine/_otlp_collect.py:add_logs": "_otlp_http and _otlp_grpc look the route up by name",
    "opentine/_cli_app.py:cmd_pricing": "opentine.cli looks the handler up by name",
    "opentine/pricing_cli.py:cmd_pricing": "opentine.cli looks the handler up by name",
    "opentine/_forge_status.py:forgejo": "looked up by the forge's name",
    "opentine/_dataset_withdraw.py:honour": "documented in docs/DATASET_CONTRIBUTORS.md",
    "opentine/policies.py:filesystem": "a field of the public PolicySet",
    "opentine/repository/pack.py:bytes_written": "a field of the result Repo.import_pack returns",
    "opentine/_tsp.py:ordering": "a TSTInfo field, set by name from the decoded token",
    "opentine/_actions_db.py:truncated_runs": "a field of the index report",
    "opentine/repository/_gc_prune.py:unreachable_bytes": "a field of tine prune --json",
    "opentine/remote/_pack_blobs.py:PackBlobs": "what a pack blob backend implements",
}


def _exported(path: Path) -> bool:
    """Whether *path* is a public module, whose ``__all__`` other people import from."""
    parts = path.relative_to(ROOT).with_suffix("").parts
    return parts[0] == "opentine" and not any(
        part.startswith("_") and part != "__init__" for part in parts
    )


def source(path: Path) -> str:
    """The module's text, its ``__all__`` blanked out (line for line) when it is private."""
    text = path.read_text(encoding="utf-8")
    if _exported(path):
        return text
    lines = text.split("\n")
    for node in ast.parse(text).body:
        if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "__all__":
            for number in range(node.lineno - 1, node.end_lineno or node.lineno):
                lines[number] = ""
    return "\n".join(lines)


def unused(paths: list[Path]) -> dict[str, str]:
    """``{"FILE:LINE name": kind}`` for every name vulture finds no use of."""
    vulture = Vulture(ignore_decorators=DECORATORS)
    for path in paths:
        vulture.scan(source(path), filename=str(path))
    if vulture.exit_code:  # it could not parse a file, so it proves nothing
        raise SystemExit("vulture failed")
    found = {}
    for item in vulture.get_unused_code(min_confidence=CONFIDENCE):
        where = Path(item.filename).relative_to(ROOT).as_posix()
        if item.typ != "attribute" and not where.startswith("tests/"):
            found[f"{where}:{item.first_lineno} {item.name}"] = item.typ
    return found


def check(found: dict[str, str], allowed: dict[str, str]) -> list[str]:
    """What to report: a name no pattern allows, and a pattern no name needs."""
    names = {}  # "FILE:LINE NAME" -> "FILE:NAME"
    for where in found:
        place, _, name = where.rpartition(" ")
        names[where] = f"{place.rpartition(':')[0]}:{name}"
    errors = [
        f"{where}: unused {found[where]}"
        for where, name in names.items()
        if not any(fnmatchcase(name, pattern) for pattern in allowed)
    ]
    return errors + [
        f"ALLOWED[{pattern!r}] matches nothing unused: drop it"
        for pattern in allowed
        if not any(fnmatchcase(name, pattern) for name in names.values())
    ]


def main() -> int:
    tops = ("opentine", "scripts", "tests")
    errors = check(unused([p for top in tops for p in sorted((ROOT / top).rglob("*.py"))]), ALLOWED)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"no dead code ({len(ALLOWED)} allowances)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
