"""``tine export --format otlp``: POST the OTLP document to a collector."""

from __future__ import annotations

import argparse
from typing import Any

import httpx

from opentine.commands.common import BRAND, _terminal, console
from opentine.commands.errors import fail
from opentine.commands.json import emit, serialize
from opentine.commands.json_agent import export_receipt, wants_json
from opentine.commands.text import endpoint_for_display
from opentine.redaction import redact_value
from opentine.repository._http import require_secure_remote
from opentine.trace._otlp_push import post, traces_url


def spans(document: dict[str, Any]) -> list[Any]:
    """The spans the exporter put in its single resource/scope envelope."""
    resource = document["resourceSpans"][0]
    return resource["scopeSpans"][0]["spans"]


def _shown(url: str) -> str:
    return _terminal(endpoint_for_display(url))  # never print a URL's credentials


def push(args: argparse.Namespace, run_id: str, document: dict[str, Any], endpoint: str) -> None:
    allow_insecure = args.allow_insecure
    url = traces_url(endpoint)
    try:
        require_secure_remote(url, allow_insecure)
    except ValueError as exc:
        fail(
            f"Refusing to push run content in cleartext to {_shown(url)}: "
            "a run carries prompts and completions. Use https, or --allow-insecure.",
            cause=exc,
        )
    try:
        status, detail = post(url, serialize(document, indent=None).encode("utf-8"))
    except (httpx.HTTPError, httpx.InvalidURL) as exc:  # InvalidURL is no HTTPError
        reason = _terminal(redact_value(str(exc)))  # httpx quotes the URL, query and all
        fail(f"OTLP export failed: {_shown(url)} is unreachable: {reason}", cause=exc)
    if not 200 <= status < 300:
        suffix = f": {_terminal(detail)}" if detail else ""
        fail(f"OTLP export rejected: {_shown(url)} returned HTTP {status}{suffix}")
    if wants_json(args):
        return emit({**export_receipt(args, run_id=run_id), "format": "otlp",
                     "endpoint": endpoint_for_display(url), "http_status": status,
                     "spans": len(spans(document))})  # fmt: skip
    console.print(
        f"[{BRAND}]# Exported[/] {len(spans(document))} span(s) [{BRAND}]to[/] "
        f"{_shown(url)} [{BRAND}]HTTP[/] {status}"
    )


__all__ = ["push", "spans"]
