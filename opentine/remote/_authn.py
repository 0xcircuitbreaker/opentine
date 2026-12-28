"""Pluggable login for the 0.52 admin surface: passkeys, and a local dev authenticator.

An :class:`Authenticator` turns a ceremony into a *subject*; the admin
surface then opens a session for it (``_admin_store``). Two ship here:

* :class:`PasskeyAuthenticator` -- WebAuthn (``_webauthn``) against a
  configured RP id and origin. The hosted service's login is this one. The
  server stores public keys only and never holds a user signing key.
* :class:`DevAuthenticator` -- ``tine serve --dev-login``: names a subject
  with no proof at all. Loopback development only; never on a public host.

Provider sign-in (GitHub, Google, an OIDC issuer) is *identity linking*
only: it can attach a verified provider identity to a subject, never mint a
signing key or vouch for a signature. ``tine serve`` implements none.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
import threading
import time
from typing import Any, Protocol
from urllib.parse import urlsplit

from opentine.remote import _webauthn
from opentine.remote._admin_store import AdminStore, check_text

CHALLENGE_TTL = 300.0


class Authenticator(Protocol):
    name: str

    def capabilities(self) -> dict[str, Any]: ...


class DevAuthenticator:
    """No proof, so only local callers: a page on another site must not reach it by name
    (DNS rebinding) or by a form post. *any_host* is ``--insecure-dev-any-host``."""

    name = "dev"

    def __init__(self, *, any_host: bool = False):
        self.any_host = any_host

    def allows(self, headers: dict[str, str]) -> bool:
        kind = headers.get("content-type", "").partition(";")[0].strip().lower()
        host, origin = headers.get("host", ""), headers.get("origin", "")
        if kind != "application/json" or (host and not self.any_host and not _local(f"//{host}")):
            return False
        return not origin or _local(origin) or (self.any_host and origin.endswith(f"://{host}"))

    def capabilities(self) -> dict[str, Any]:
        return {"path": "auth/dev/login", "proof": "none (development only)"}

    def login(self, request: dict[str, Any]) -> str:
        return "dev:" + check_text(request.get("subject"), "subject")


class _Challenges:
    """Challenges the server recognises without remembering them.

    A challenge is ``HMAC(key, purpose, rest) || rest`` with ``rest`` an expiry, a nonce
    and the subject it was issued for. Asking for one stores nothing, so no number of
    requests keeps another user from getting one. Only the challenge of a ceremony that
    *succeeded* is remembered, until it expires: each works once. The key lives as long
    as the process.
    """

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._key = secrets.token_bytes(32)
        self._used: dict[bytes, float] = {}
        self._lock = threading.Lock()

    def _mac(self, purpose: str, rest: bytes) -> bytes:
        return hmac.new(self._key, purpose.encode() + b"\0" + rest, hashlib.sha256).digest()

    def issue(self, purpose: str, subject: str) -> str:
        expires = struct.pack(">d", self.clock() + CHALLENGE_TTL)
        rest = expires + secrets.token_bytes(16) + subject.encode("utf-8")
        return _webauthn.b64url(self._mac(purpose, rest) + rest)

    def _open(self, challenge: Any, purpose: str) -> tuple[bytes, float, str]:
        raw = _webauthn.unb64url(challenge, "challenge") if isinstance(challenge, str) else b""
        mac, rest = raw[:32], raw[32:]
        if len(rest) >= 24 and hmac.compare_digest(mac, self._mac(purpose, rest)):
            expires = struct.unpack(">d", rest[:8])[0]
            with self._lock:
                live = expires > self.clock() and mac not in self._used
            if live:
                return mac, expires, rest[24:].decode("utf-8")
        raise _webauthn.WebAuthnError("unknown or expired challenge")

    def peek(self, challenge: Any, purpose: str) -> str:
        """The subject a live, unused *challenge* was issued for."""
        return self._open(challenge, purpose)[2]

    def use(self, challenge: Any, purpose: str) -> None:
        """Spend *challenge* once its ceremony verified; refuse a second use."""
        mac, expires, _ = self._open(challenge, purpose)
        with self._lock:
            now = self.clock()
            self._used = {k: v for k, v in self._used.items() if v > now}
            if mac in self._used:
                raise _webauthn.WebAuthnError("unknown or expired challenge")
            self._used[mac] = expires


def _local(url: str) -> bool:
    try:
        return urlsplit(url).hostname in ("localhost", "127.0.0.1", "::1")
    except ValueError:
        return False


def _origin_ok(origin: str) -> bool:
    """An ``https://host[:port]`` origin, or plain http on a loopback host only."""
    try:
        parts = urlsplit(origin)
        parts.port  # noqa: B018 -- raises on a malformed port
    except ValueError:
        return False
    if parts.path or parts.query or parts.fragment or parts.username or not parts.hostname:
        return False
    loopback = parts.hostname in ("localhost", "127.0.0.1", "::1")
    return parts.scheme == "https" or (parts.scheme == "http" and loopback)


class PasskeyAuthenticator:
    name = "passkey"

    def __init__(self, store: AdminStore, *, rp_id: str, origin: str, rp_name: str = "OpenTine"):
        if not rp_id or not _origin_ok(origin):
            raise ValueError("passkeys need an RP id and an https (or localhost) origin")
        self.store, self.rp_id, self.origin, self.rp_name = store, rp_id, origin, rp_name
        self.challenges = _Challenges()

    def capabilities(self) -> dict[str, Any]:
        return {"rp_id": self.rp_id, "algorithms": [_webauthn.ES256, _webauthn.EDDSA],
                "attestation": "none", "paths": ["auth/passkey/registration",
                                                 "auth/passkey/assertion"]}  # fmt: skip

    def registration_options(self, subject: str) -> dict[str, Any]:
        user_id = _webauthn.b64url(hashlib.sha256(subject.encode()).digest())
        return {
            "challenge": self.challenges.issue("register", subject),
            "rp": {"id": self.rp_id, "name": self.rp_name},
            "user": {"id": user_id, "name": subject, "displayName": subject},
            "pubKeyCredParams": [{"type": "public-key", "alg": _webauthn.ES256},
                                 {"type": "public-key", "alg": _webauthn.EDDSA}],
            "attestation": "none",
            "timeout": int(CHALLENGE_TTL * 1000),
            "authenticatorSelection": {"residentKey": "required",
                                       "userVerification": "required"},
        }  # fmt: skip

    def register(self, subject: str, request: dict[str, Any]) -> dict[str, Any]:
        owner = self.challenges.peek(request.get("challenge"), "register")
        if owner != subject:
            raise _webauthn.WebAuthnError("challenge was issued to another subject")
        row = _webauthn.verify_registration(
            request, request["challenge"], rp_id=self.rp_id, origin=self.origin
        )
        self.challenges.use(request["challenge"], "register")
        credential_id = row.pop("credential_id")
        self.store.add_credential(credential_id, {**row, "subject": subject})
        return {"credential_id": credential_id, "subject": subject, "alg": row["alg"]}

    def assertion_options(self) -> dict[str, Any]:
        return {"challenge": self.challenges.issue("login", ""), "rpId": self.rp_id,
                "allowCredentials": [], "userVerification": "required",
                "timeout": int(CHALLENGE_TTL * 1000)}  # fmt: skip

    def login(self, request: dict[str, Any]) -> str:
        self.challenges.peek(request.get("challenge"), "login")
        credential_id = request.get("credential_id")
        credential = self.store.credential(credential_id) if isinstance(credential_id, str) else 0
        if not credential:
            raise _webauthn.WebAuthnError("unknown credential")
        counter = _webauthn.verify_assertion(
            request, credential, request["challenge"], rp_id=self.rp_id, origin=self.origin
        )
        self.challenges.use(request["challenge"], "login")
        try:
            self.store.bump_counter(credential_id, counter)
        except ValueError as exc:
            raise _webauthn.WebAuthnError(str(exc)) from exc
        return credential["subject"]


__all__ = ["Authenticator", "DevAuthenticator", "PasskeyAuthenticator"]
