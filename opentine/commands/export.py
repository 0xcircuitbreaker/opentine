"""``tine export``: ship a recorded run into the OpenTelemetry ecosystem.

``tine import`` reads a foreign agent trace into OpenTine; this is the other
direction, and the same converter runs it. The document is built by
:func:`opentine.trace.exporters.to_otel_genai_document`, the exact inverse of
the ``otel-json`` importer, so a run exported here and imported back is the run
that was exported — a round trip this command's tests assert rather than assume.
Export is read-only. ``atif``, ``agent-trace``, ``citation``, ``ro-crate``, ``entire`` and
``git-ai`` (both into a git repository: :mod:`opentine.commands.export_entire`) have own modules.

Destinations
------------
``--format otel-json``  (the default) writes the OTLP/JSON document (one
                        ``resourceSpans`` envelope) to stdout or ``--output
                        PATH`` (no overwrite without ``--force``). Stdout,
                        the written file and the OTLP body all use the CLI's
                        one serializer (``_cli_json.serialize``): the document a
                        collector receives is the document a file gets, and both
                        stay pipeable and diffable.
``--format otlp``       POSTs that same document to an OTLP/HTTP collector.

``--endpoint URL`` names the collector and implies ``--format otlp``; otherwise
``OTEL_EXPORTER_OTLP_ENDPOINT`` (what every OTel SDK reads) names it.
``/v1/traces`` is appended to it unless it already ends there, which is the
OTLP/HTTP base-endpoint convention. The receipt (URL, span count, HTTP status) is
printed only for a collector that accepted the spans: a connection failure or a
non-2xx reply exits 1, never a silently dropped export.

A cleartext push is refused unless the endpoint is a loopback IP or
``--allow-insecure`` is given: a run carries prompts and completions, as
sensitive as the repository objects the v3 transport verbs guard the same way.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Any

import httpx

from opentine._citation_export import CITATION_FORMATS
from opentine._citation_export import CITATION_FORMATS as CITATIONS
from opentine._codec_io import standard_frame
from opentine._export_write import unsafe_destination, write_private
from opentine._graph_serde import run_from_dict, run_to_dict
from opentine._vendor_io import VENDOR_FORMATS, export_document
from opentine.commands.common import BRAND, _find_run, _terminal, console
from opentine.commands.export_entire import REPO_FORMATS, export_entire
from opentine.commands.flags import _require_output_slot, refuse_unhonoured
from opentine.commands.intoto import add_intoto_export_args, export_intoto
from opentine.commands.json import emit, serialize
from opentine.commands.text import endpoint_for_display
from opentine.core import Run
from opentine.redaction import redact_value
from opentine.repository._http import require_secure_remote
from opentine.trace._otlp_push import TRACES_PATH, post, traces_url
from opentine.trace.exporters import to_otel_genai_document

__all__ = ["EXPORT_FORMATS", "TRACES_PATH", "add_export_parser", "cmd_export"]

EXPORT_FORMATS = ("otel-json", "otlp", "atif", "intoto", "agent-trace", *REPO_FORMATS, *CITATIONS,
                  *VENDOR_FORMATS)  # fmt: skip
ENDPOINT_ENV = "OTEL_EXPORTER_OTLP_ENDPOINT"
DEFAULT_SERVICE_NAME = "opentine"


def add_export_parser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = subparsers.add_parser("export", help="Export a run as OpenTelemetry GenAI spans")
    parser.add_argument("run_id", help="Run to export: a .tine file, or an id under .tine_runs")
    parser.add_argument("--format", choices=EXPORT_FORMATS, default="otel-json")
    parser.add_argument("--output", metavar="PATH", help="Write the document here, not stdout")
    parser.add_argument("--force", action="store_true", help="Replace an existing --output")
    compress = "Write --output as a .gz or .zst file instead of plain JSON"
    parser.add_argument("--compress", choices=("gzip", "zstd"), help=compress)
    parser.add_argument(
        "--endpoint",
        metavar="URL",
        help=f"OTLP/HTTP collector to POST to; implies --format otlp (default ${ENDPOINT_ENV})",
    )
    parser.add_argument(
        "--service-name",
        metavar="NAME",
        default=DEFAULT_SERVICE_NAME,
        help="resource service.name carried by the exported spans",
    )
    parser.add_argument(
        "--allow-insecure",
        action="store_true",
        help="Permit a cleartext http:// endpoint (a loopback IP like 127.0.0.1 needs no opt-in)",
    )
    add_intoto_export_args(parser)  # signed in-toto/DSSE provenance: _cli_intoto
    return parser


def _endpoint(args: argparse.Namespace) -> str | None:
    """The collector to push to, or ``None`` for a document on stdout/``--output``.

    ``--endpoint`` implies ``--format otlp``: argparse cannot tell an explicit
    ``--format otel-json`` from the default, so the flag that names a
    destination is the one that decides, and the help text says so.
    """
    endpoint = (args.endpoint or "").strip()
    if not endpoint and args.format == "otlp":
        endpoint = os.environ.get(ENDPOINT_ENV, "").strip()
        if not endpoint:
            console.print(
                "[red]--format otlp needs a collector: pass --endpoint URL "
                f"or set {ENDPOINT_ENV}.[/]"
            )
            raise SystemExit(1)
    return endpoint or None


def _refuse_unusable_flags(args: argparse.Namespace, endpoint: str | None) -> None:
    """Refuse a flag this destination cannot honour instead of dropping it."""
    if getattr(args, "compress", None) and not args.output:
        console.print("[red]--compress has no effect without --output.[/]")
        raise SystemExit(1)
    if endpoint is not None:
        refuse_unhonoured(
            args,
            ("output", "force"),
            mode="with an OTLP push",
            hint="The document goes to the collector; export without --endpoint to write a file.",
        )
        return
    refuse_unhonoured(
        args,
        ("allow_insecure",),
        mode="without an OTLP push",
        hint="It relaxes the transport check on --endpoint; a written document has no transport.",
    )
    if not args.output:
        refuse_unhonoured(
            args,
            ("force",),
            mode="without --output",
            hint="--force replaces an existing document; stdout has nothing to replace.",
        )


def _spans(document: dict[str, Any]) -> list[Any]:
    """The spans the exporter put in its single resource/scope envelope."""
    resource = document["resourceSpans"][0]
    return resource["scopeSpans"][0]["spans"]


def _write(document: dict[str, Any], output: Path | None, compress: str | None = None) -> None:
    if output is None:
        # The CLI's one JSON writer: no Rich wrapping or markup on machine output.
        emit(document)
        return
    # Atomic replace, like every other artifact writer: a symlink at the
    # destination is replaced, never written through.
    text = (serialize(document) + "\n").encode()
    write_private(output, standard_frame(text, compress) if compress else text)
    shown = f"{len(document['steps'])} ATIF step(s)" if "steps" in document else None
    shown = shown or "files" in document and f"{len(document['files'])} Agent Trace file(s)"
    spans = "resourceSpans" in document and f"{len(_spans(document))} span(s)"
    shown = shown or spans or "1 vendor document"
    console.print(f"[{BRAND}]# Exported[/] {shown} [{BRAND}]to[/] {_terminal(output)}")


def _shown(url: str) -> str:
    return _terminal(endpoint_for_display(url))  # never print a URL's credentials


def _push(document: dict[str, Any], endpoint: str, allow_insecure: bool) -> None:
    url = traces_url(endpoint)
    try:
        require_secure_remote(url, allow_insecure)
    except ValueError as exc:
        console.print(
            f"[red]Refusing to push run content in cleartext to {_shown(url)}: "
            "a run carries prompts and completions. Use https, or --allow-insecure.[/]"
        )
        raise SystemExit(1) from exc
    try:
        status, detail = post(url, serialize(document, indent=None).encode("utf-8"))
    except (httpx.HTTPError, httpx.InvalidURL) as exc:  # InvalidURL is no HTTPError
        reason = _terminal(redact_value(str(exc)))  # httpx quotes the URL, query and all
        console.print(f"[red]OTLP export failed:[/] {_shown(url)} is unreachable: {reason}")
        raise SystemExit(1) from exc
    if not 200 <= status < 300:
        suffix = f": {_terminal(detail)}" if detail else ""
        console.print(f"[red]OTLP export rejected:[/] {_shown(url)} returned HTTP {status}{suffix}")
        raise SystemExit(1)
    console.print(
        f"[{BRAND}]# Exported[/] {len(_spans(document))} span(s) [{BRAND}]to[/] "
        f"{_shown(url)} [{BRAND}]HTTP[/] {status}"
    )


def cmd_export(args: argparse.Namespace) -> None:
    if export_intoto(args):  # handled there, or its signing flags refused here
        return
    if args.format in REPO_FORMATS:  # --output is a git repository: _cli_export_entire
        return export_entire(args)
    endpoint = _endpoint(args)
    _refuse_unusable_flags(args, endpoint)
    output = Path(args.output) if args.output else None
    if output is not None:
        _require_output_slot(output, args.force)
        if reason := unsafe_destination(output):
            console.print(f"[red]Refusing to export: {reason}: {_terminal(output)}[/]")
            raise SystemExit(1)
    path = _find_run(args.run_id)
    if not path:
        console.print(f"[red]Run not found: {_terminal(args.run_id)}[/]")
        raise SystemExit(1)
    try:
        # Scrubbed again on the way out (a pre-0.9.1 .tine keeps secrets in prose
        # and under unknown field names) by the writer's own redaction, field names
        # included: the ``gen_ai.prompt`` kvlist splits each name from its value.
        raw = Run.load(path)
        run = run_from_dict(run_to_dict(raw, redact=True), type(raw))
        if args.format in CITATION_FORMATS:  # pinned to the digest: _citation_export
            from opentine._citation_export import cli_export

            return cli_export(args.format, Path(path), run, output, args.compress, endpoint)
        if args.format == "agent-trace":  # counts read before redaction: _agent_trace
            from opentine._agent_trace import cli_record

            document = redact_value(cli_record(raw, endpoint))
        elif args.format == "atif" or args.format in VENDOR_FORMATS:  # files, never pushed
            if endpoint is not None:
                raise ValueError(
                    f"--format {args.format} writes a file; it cannot be pushed to --endpoint"
                )
            from opentine._atif_export import to_atif

            atif = args.format == "atif"  # Harbor's trajectory, else a vendor body: _vendor_io
            document = redact_value(to_atif(run) if atif else export_document(args.format, run))
        else:
            document = redact_value(to_otel_genai_document(run, service_name=args.service_name))
        # Write and push share the conversion's guard: ``serialize`` refuses a
        # document it cannot render faithfully (too deep, a cycle) rather than
        # writing a truncation marker, and that refusal must exit 1 like any other.
        if endpoint is None:
            _write(document, output, getattr(args, "compress", None))
        else:
            _push(document, endpoint, args.allow_insecure)
    # KernelError subclasses ValueError, so a refusing artifact reads as a
    # refusal here rather than as an interpreter traceback.
    except (OSError, RecursionError, TypeError, ValueError) as exc:
        console.print(f"[red]Export failed:[/] {_terminal(exc)}")
        raise SystemExit(1) from exc
