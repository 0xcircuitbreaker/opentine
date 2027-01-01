"""Small WSGI response helpers shared by the reference transport."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from opentine._canon_json import compact_sorted_ascii
from opentine.remote._admission import RefRefused


def response(
    start_response,
    status: str,
    body: bytes,
    content_type: str,
    headers: Iterable[tuple[str, str]] = (),
):
    start_response(
        status,
        [
            ("Content-Length", str(len(body))),
            ("Content-Type", content_type),
            ("Cache-Control", "no-store"),
            *headers,
        ],
    )
    return [body]


def refusal(message: str, exc: BaseException) -> dict[str, str]:
    """The error body of a refused request; an admission refusal names its ref."""
    return {"error": f"{message}: {exc}" if isinstance(exc, RefRefused) else message}


def json_response(
    start_response,
    status: str,
    value: Any,
    headers: Iterable[tuple[str, str]] = (),
):
    body = compact_sorted_ascii(value)
    return response(start_response, status, body, "application/json", headers)


def request_headers(environ: dict[str, Any]) -> dict[str, str]:
    headers = {
        key[5:].replace("_", "-").lower(): str(value)
        for key, value in environ.items()
        if key.startswith("HTTP_")
    }
    if environ.get("CONTENT_TYPE"):
        headers["content-type"] = environ["CONTENT_TYPE"]
    return headers
