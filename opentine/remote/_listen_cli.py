"""``tine serve`` flags: the storage root, the address, TLS and the single static token."""

from __future__ import annotations

import argparse
import os


class DefaultTenant(str):
    """The tenant when ``--tenant`` was not typed, which ``check-vsas`` must know."""


def add_listen_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--root", default=".tine-remote",
                        help="Storage directory (default .tine-remote)")  # fmt: skip
    parser.add_argument("--host", default="127.0.0.1",
                        help="Address to listen on (default 127.0.0.1)")  # fmt: skip
    parser.add_argument("--port", type=int, default=8787, help="Port to listen on (default 8787)")
    default = DefaultTenant(os.environ.get("TINE_REMOTE_TENANT", "default"))
    parser.add_argument("--tenant", default=default,
        help="The tenant to serve (default: $TINE_REMOTE_TENANT, else default)")  # fmt: skip
    parser.add_argument("--role", choices=("reader", "writer", "admin"), default="writer",
                        help="The role of the --token-env token (default writer)")  # fmt: skip
    parser.add_argument("--token-env", default="TINE_REMOTE_TOKEN",
                        help="Environment variable holding the bearer token")  # fmt: skip
    parser.add_argument("--cert", help="TLS certificate file (PEM)")
    parser.add_argument("--key", help="TLS private key file (PEM)")
    parser.add_argument("--insecure-dev", action="store_true",
                        help="Serve plain HTTP, on loopback only")  # fmt: skip
    parser.add_argument(
        "--insecure-dev-any-host",
        action="store_true",
        help="Allow --insecure-dev (plaintext bearer tokens) on a non-loopback --host",
    )


__all__ = ["add_listen_arguments"]
