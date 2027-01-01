"""Which certificate authorities the remote client trusts.

The client ignores the environment (``trust_env=False``: no proxies, no netrc),
so ``SSL_CERT_FILE``, the standard OpenSSL variable for a private CA or a
self-signed certificate, is read here. As with OpenSSL it replaces the default
authorities. The certificate and the host name are always checked.
"""

from __future__ import annotations

import os
import ssl
from urllib.parse import urlsplit

import httpx

CA_FILE = "SSL_CERT_FILE"


def authorities(url: str) -> ssl.SSLContext | bool:
    """The ``verify=`` of an httpx client for *url*: ``SSL_CERT_FILE``, else the defaults."""
    path = os.environ.get(CA_FILE)
    if not path or urlsplit(url).scheme != "https":
        return True
    try:
        context = ssl.create_default_context(cafile=path)
    except OSError as exc:  # ssl.SSLError too: the file holds no certificate
        raise ValueError(f"{CA_FILE} ({path}) is not a readable PEM file of CAs: {exc}") from exc
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def explained(error: BaseException) -> BaseException:
    """*error*, saying what to do when it is an untrusted certificate."""
    if isinstance(error, httpx.ConnectError) and "CERTIFICATE_VERIFY_FAILED" in str(error):
        return httpx.ConnectError(
            f"{error}; for a private CA or a self-signed certificate, set {CA_FILE} to its PEM file"
        )
    return error


__all__ = ["authorities", "explained"]
