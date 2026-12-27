"""Reference self-hosted remote construction and TLS server entry point."""

from __future__ import annotations

import argparse
import ipaddress
import os
import ssl
from pathlib import Path
from typing import Any
from wsgiref.simple_server import make_server

from opentine.remote._admin_cli import add_admin_parsers, cmd_serve_admin
from opentine.remote._admin_surface import add_admin_surface_arguments, admin_options, attach_admin
from opentine.remote._ci_exchange import CIExchange
from opentine.remote._events_setup import attach_events
from opentine.remote._gateway import GatewayApp
from opentine.remote._http_server import ThreadingWSGIServer, TimeoutRequestHandler
from opentine.remote._limits import Limits
from opentine.remote._mirror_serve import add_mirror_arguments, attach_mirror, mirror_options
from opentine.remote._serve_admission import add_admission_arguments, serve_admission
from opentine.remote._serve_auth import add_auth_arguments, limits_config, serve_identities
from opentine.remote._token_scope import ScopedPolicy
from opentine.remote._token_store import TokenIdentityProvider, TokenStore
from opentine.remote._worm_config import object_store_from_env
from opentine.remote.app import RemoteApp
from opentine.remote.backend import FilesystemObjectStore, SQLiteBackend
from opentine.remote.interfaces import IdentityProvider, KeyProvider
from opentine.remote.security import LocalKeyProvider, RoleAuthorizationPolicy
from opentine.remote.service import RemoteService


def _loopback(host: str) -> bool:
    if host.lower() in {"localhost", "localhost."}:
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def reference_app(
    root: str | Path,
    *,
    identities: IdentityProvider,
    keys: KeyProvider | None = None,
    authorization=None,
    admission=None,
    audit_key: bytes | None = None,
    migrate_legacy_audit: bool = False,
    reanchor_audit_head: str | None = None,
    max_request_bytes: int = 16 * 1024 * 1024,
    max_upload_bytes: int = 256 * 1024 * 1024,
    fast_forward_heads: bool = False,
    uncompressed_tenants: tuple[str, ...] = (),
    webhooks_allow_private: bool = False,
    admin: dict[str, Any] | None = None,
    limits: dict | None = None,
    ci_trust: str | Path | None = None,
    mirror: dict[str, Any] | None = None,
) -> RemoteApp:
    """0.52: scoped tokens (``_token_store``), quotas and CI exchange (``_gateway``)."""
    state = Path(root).resolve()
    tokens = TokenStore.at(state)
    identities = TokenIdentityProvider(tokens, identities)
    key_provider = keys or LocalKeyProvider.from_env()
    objects = object_store_from_env(
        state, key_provider, uncompressed_tenants=frozenset(uncompressed_tenants)
    ) or FilesystemObjectStore(
        state / "objects", key_provider, uncompressed_tenants=frozenset(uncompressed_tenants)
    )
    chain_key = audit_key
    if chain_key is None:
        derive = getattr(key_provider, "derive_audit_key", None)
        if not callable(derive):
            raise RuntimeError("key provider must derive an audit key or receive audit_key")
        chain_key = derive()
    index = SQLiteBackend(
        state / "metadata.sqlite3",
        audit_key=chain_key,
        migrate_legacy_audit=migrate_legacy_audit,
        reanchor_audit_head=reanchor_audit_head,
    )
    service = RemoteService(
        objects,
        index,
        identities,
        ScopedPolicy(authorization or RoleAuthorizationPolicy()),
        admission=admission,
        fast_forward_heads=fast_forward_heads,
    )
    attach_events(service, state, allow_private=webhooks_allow_private)
    attach_admin(service, state, **(admin or {}))  # 0.52: session, login, tenants
    attach_mirror(service, mirror)  # 0.55: caps.project.mirror, off by default
    exchange = CIExchange.load(ci_trust, tokens) if ci_trust else None
    return GatewayApp(
        service,
        state,
        tokens=tokens,
        limits=Limits(state, limits),
        exchange=exchange,
        max_request_bytes=max_request_bytes,
        max_upload_bytes=max_upload_bytes,
    )


def add_serve_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("serve", help="Run the minimal self-hosted v3 remote")
    parser.add_argument("--root", default=".tine-remote")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--tenant", default=os.environ.get("TINE_REMOTE_TENANT", "default"))
    parser.add_argument("--role", choices=("reader", "writer", "admin"), default="writer")
    parser.add_argument("--token-env", default="TINE_REMOTE_TOKEN")
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--insecure-dev", action="store_true")
    parser.add_argument(
        "--insecure-dev-any-host",
        action="store_true",
        help="Allow --insecure-dev (plaintext bearer tokens) on a non-loopback --host",
    )
    parser.add_argument(
        "--writer-promotes",
        action="store_true",
        help="Let writers move promotions/* and existing tags/* (admin-only by default)",
    )
    parser.add_argument(
        "--fast-forward-heads",
        action="store_true",
        help="Refuse non-fast-forward heads/* moves unless an admin pushes with --force",
    )
    parser.add_argument(
        "--uncompressed-tenant",
        action="append",
        default=[],
        metavar="TENANT",
        help="Store this tenant's objects sealed but uncompressed (repeatable)",
    )
    parser.add_argument(
        "--webhooks-allow-private",
        action="store_true",
        help="Let webhooks target private/loopback addresses and http:// (self-host only)",
    )
    parser.add_argument("--timeout", type=int, default=30, help="Per-connection socket timeout (s)")
    parser.add_argument(
        "--header-timeout", type=int, default=10, help="Seconds to send TLS + request headers"
    )
    parser.add_argument(
        "--request-deadline", type=int, default=60, help="Absolute request deadline (s)"
    )
    parser.add_argument("--max-body-mb", type=int, default=16, help="Max single request size (MiB)")
    parser.add_argument(
        "--max-upload-mb", type=int, default=256, help="Max resumed pack size (MiB)"
    )
    parser.add_argument("--max-connections", type=int, default=16, help="Maximum worker threads")
    parser.add_argument(
        "--max-connections-per-peer", type=int, help="Worker threads one peer may hold (half)"
    )
    parser.add_argument(
        "--migrate-legacy-audit",
        action="store_true",
        help="One-time trust-on-migration for pre-HMAC audit rows",
    )
    parser.add_argument(
        "--reanchor-audit-head",
        metavar="SHA256",
        help="Recover a verified chain only when its computed head equals SHA256",
    )
    parser.add_argument(
        "--otlp", action="store_true", help="Serve an OTLP/HTTP receiver that saves runs instead"
    )
    parser.add_argument("--otlp-port", type=int, default=4318, help="OTLP/HTTP port (4318)")
    parser.add_argument(
        "--otlp-idle", type=float, default=30.0, help="Save a trace after this many idle seconds"
    )
    from opentine._otlp_serve import add_otlp_grpc_args

    add_otlp_grpc_args(parser)
    add_auth_arguments(parser)
    add_admin_surface_arguments(parser)
    add_admission_arguments(parser)
    add_mirror_arguments(parser)
    add_admin_parsers(parser)


def cmd_serve(args: argparse.Namespace, console: Any) -> None:
    if getattr(args, "admin_action", None):
        return cmd_serve_admin(args, console)
    if args.otlp:
        from opentine._otlp_serve import serve as serve_otlp

        return serve_otlp(args, console, _loopback)
    if not args.insecure_dev and not (args.cert and args.key):
        raise SystemExit("TLS --cert and --key-file are required unless --insecure-dev is explicit")
    if args.insecure_dev and not (_loopback(args.host) or args.insecure_dev_any_host):
        raise SystemExit(
            "--insecure-dev sends bearer tokens in plaintext: it serves loopback only "
            "unless --insecure-dev-any-host is also given"
        )
    peer_limit = args.max_connections_per_peer
    limits = (args.timeout, args.header_timeout, args.request_deadline, args.max_body_mb)
    limits += (args.max_upload_mb, args.max_connections, peer_limit or 1)
    if min(limits) < 1:
        raise SystemExit("timeout and server limits must be positive")
    identities = serve_identities(args)
    application = reference_app(
        args.root,
        identities=identities,
        authorization=RoleAuthorizationPolicy(writer_promotes=args.writer_promotes),
        admission=serve_admission(args),
        max_request_bytes=args.max_body_mb * 1024 * 1024,
        max_upload_bytes=args.max_upload_mb * 1024 * 1024,
        migrate_legacy_audit=args.migrate_legacy_audit,
        reanchor_audit_head=args.reanchor_audit_head,
        fast_forward_heads=args.fast_forward_heads,
        uncompressed_tenants=tuple(args.uncompressed_tenant),
        webhooks_allow_private=args.webhooks_allow_private,
        admin=admin_options(args),
        limits=limits_config(args),
        ci_trust=args.ci_trust,
        mirror=mirror_options(args),
    )
    handler_limits = {"timeout": args.timeout, "header_timeout": args.header_timeout}
    handler = type("_Handler", (TimeoutRequestHandler,), handler_limits)
    server_limits = {"max_workers": args.max_connections, "max_per_peer": peer_limit}
    server_limits["request_deadline"] = args.request_deadline
    server_class = type("_Server", (ThreadingWSGIServer,), server_limits)
    server = make_server(
        args.host,
        args.port,
        application,
        server_class=server_class,
        handler_class=handler,
    )
    scheme = "http"
    if not args.insecure_dev:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(args.cert, args.key)
        server.ssl_context = context
        scheme = "https"
    console.print(f"OpenTine remote listening on {scheme}://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
