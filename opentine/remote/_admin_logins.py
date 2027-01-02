"""Sessions and passkeys of the admin surface's state (:mod:`._admin_store`)."""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import TYPE_CHECKING, Any

SESSION_PREFIX = "tine_sess_"
SESSION_TTL = 7 * 24 * 3600
MAX_PASSKEYS = 20  # per subject
MAX_SESSIONS = 100  # per subject; one more ends the oldest


class Conflict(Exception):
    """The request is well formed but the state refuses it (HTTP 409)."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


class LoginRows:
    clock: Callable[[], float]
    if TYPE_CHECKING:

        def edit(self) -> AbstractContextManager[dict[str, Any]]: ...

        def read(self) -> dict[str, Any]: ...

    # -- sessions -------------------------------------------------------------
    def open_session(self, subject: str, method: str) -> dict[str, Any]:
        token = SESSION_PREFIX + secrets.token_urlsafe(32)
        now = self.clock()
        row = {"subject": subject, "method": method, "created": now, "expires": now + SESSION_TTL}
        with self.edit() as state:
            live = {k: v for k, v in state["sessions"].items() if v["expires"] > now}
            mine = [k for k, v in live.items() if v["subject"] == subject]
            mine.sort(key=lambda k: live[k]["created"], reverse=True)
            for old in mine[MAX_SESSIONS - 1 :]:
                del live[old]
            state["sessions"] = live
            state["sessions"][digest(token)] = row
        return {"token": token, **self._public_session(row)}

    def session(self, token: str) -> dict[str, Any] | None:
        row = self.read()["sessions"].get(digest(token))
        if row is None or row["expires"] <= self.clock():
            return None
        return row

    def close_session(self, token: str) -> bool:
        with self.edit() as state:
            return state["sessions"].pop(digest(token), None) is not None

    @staticmethod
    def _public_session(row: dict[str, Any]) -> dict[str, Any]:
        return {"subject": row["subject"], "method": row["method"],
                "expires_at": int(row["expires"])}  # fmt: skip

    # -- passkey credentials (public keys only) ---------------------------------
    def add_credential(self, credential_id: str, row: dict[str, Any]) -> None:
        with self.edit() as state:
            if credential_id in state["credentials"]:
                raise Conflict("credential is already registered", "auth.credential_exists")
            held = sum(c.get("subject") == row["subject"] for c in state["credentials"].values())
            if held >= MAX_PASSKEYS:
                raise Conflict("too many passkeys for this subject", "passkey.limit")
            state["credentials"][credential_id] = row

    def credential(self, credential_id: str) -> dict[str, Any] | None:
        return self.read()["credentials"].get(credential_id)

    def bump_counter(self, credential_id: str, counter: int) -> None:
        with self.edit() as state:
            row = state["credentials"][credential_id]  # a racing login may have moved it on:
            if int(row.get("sign_count", 0)) and counter <= int(row["sign_count"]):
                raise ValueError("signature counter is stale (a concurrent login?)")
            row["sign_count"] = counter


__all__ = ["SESSION_PREFIX", "SESSION_TTL", "Conflict", "LoginRows", "digest"]
