"""Open signup gives out only tenant names that no identity source of the server knows."""

from __future__ import annotations

import json

import pytest

from opentine.remote import Identity, LocalKeyProvider, StaticTokenIdentityProvider, server
from opentine.remote.security import OIDCIdentityProvider
from tests._auth_helpers import call as _call
from tests.test_admin_api import ORIGIN, RP

ADMIN = {"dev_login": True, "open_signup": True, "passkey_rp_id": RP, "passkey_origin": ORIGIN}
TOKENS = {
    "acme-reader": Identity("ann", "acme", ("reader",)),
    "acme-admin": Identity("root", "acme", ("admin",)),
    "ci-a": Identity("ci", "a", ("reader",)),
    "ci-b": Identity("ci", "b", ("admin",)),
}


def call(app, method, path, body=None, token=None):
    status, _, out = _call(app, method, path, body, token)
    return status, json.loads(out) if out else None


def _app(tmp_path, identities=None, **kwargs):
    identities = identities or StaticTokenIdentityProvider(TOKENS)
    return server.reference_app(tmp_path / "r", identities=identities,
                                keys=LocalKeyProvider(b"k" * 32), admin=ADMIN,
                                **kwargs)  # fmt: skip


def _session(app, subject="visitor"):
    return call(app, "POST", "/v1/auth/dev/login", {"subject": subject})[1]["token"]


def _create(app, name, token):
    status, body = call(app, "POST", "/v1/tenants", {"name": name}, token)
    return status, (body or {}).get("code")


@pytest.mark.parametrize("state", ["live", "expired", "revoked"])
def test_a_name_a_scoped_token_holds_is_taken(tmp_path, state):
    app = _app(tmp_path)
    _, record = app.tokens.mint("customer", "write", ["*"], ttl=60)
    if state == "revoked":
        app.tokens.revoke(record["id"])
    if state == "expired":
        real = app.tokens.now
        app.tokens.now = lambda: real() + 3600
    for token in (_session(app), "acme-reader", "acme-admin"):
        assert _create(app, "customer", token) == (409, "tenant.exists")
    assert app.service.admin.store.tenant("customer") is None
    assert _create(app, "free-name", _session(app)) == (201, None)


def test_a_name_a_ci_trust_rule_holds_is_taken(tmp_path):
    rule = {"claims": {"repository": "customer/app"}, "tenant": "customer", "access": "write",
            "refs": ["heads/ci/"]}  # fmt: skip
    trust = tmp_path / "trust.json"
    trust.write_text(json.dumps({"issuers": [{
        "name": "github", "provider": "github", "audience": "https://tine.example",
        "jwks": {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k", "alg": "EdDSA",
                           "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]},
        "rules": [rule]}]}), "utf-8")  # fmt: skip
    app = _app(tmp_path, ci_trust=trust)
    assert _create(app, "customer", _session(app)) == (409, "tenant.exists")


def test_a_name_with_a_quota_or_an_audited_use_is_taken(tmp_path):
    app = _app(tmp_path, limits={"tenants": {"metered": {"storage_bytes": 5}}})
    assert _create(app, "metered", _session(app)) == (409, "tenant.exists")
    past = Identity("ann", "past", ("reader",))
    app.service._audit(past, "past", "read_ref", "ok", {})
    app.service._audit(past, "tried", "read_ref", "denied", {})
    assert _create(app, "past", _session(app)) == (409, "tenant.exists")
    assert _create(app, "tried", _session(app)) == (201, None)


def test_a_reader_cannot_register_its_own_tenant(tmp_path):
    app = _app(tmp_path)
    assert _create(app, "acme", "acme-reader") == (409, "tenant.exists")
    secret, _ = app.tokens.mint("acme", "write", ["*"])
    assert _create(app, "acme", secret) == (409, "tenant.exists")
    assert _create(app, "acme", "acme-admin") == (201, None)


def test_with_an_issuer_that_names_tenants_only_their_own_admin_registers_them(tmp_path):
    claims = {
        "admin": {"sub": "u1", "tenant": "customer", "roles": ["admin"]},
        "reader": {"sub": "u2", "tenant": "customer", "roles": ["reader"]},
        "other": {"sub": "u3", "tenant": "elsewhere", "roles": ["admin"]},
    }
    app = _app(tmp_path, OIDCIdentityProvider(lambda token: claims[token]))
    for token in (_session(app), "reader", "other"):
        assert _create(app, "customer", token) == (403, "tenant.signup_closed")
    caps = call(app, "GET", "/v1/capabilities", token="admin")[1]
    assert '"open_signup": true' not in json.dumps(caps)
    assert _create(app, "customer", "admin") == (201, None)


def test_a_subject_two_tenants_share_holds_no_role_across_them(tmp_path):
    app = _app(tmp_path)
    assert _create(app, "new", "ci-a") == (403, "tenant.forbidden")
    assert _create(app, "b", "ci-b") == (201, None)
    assert call(app, "GET", "/v1/tenants/b/members", token="ci-b")[0] == 200
    assert call(app, "GET", "/v1/tenants/b/members", token="ci-a")[0] == 404
    assert call(app, "PUT", "/v1/tenants/b/members/x", {"role": "admin"}, "ci-a")[0] == 404
    assert [t["name"] for t in call(app, "GET", "/v1/session", token="ci-a")[1]["tenants"]] == ["a"]
    options = "/v1/auth/passkey/registration/options"
    assert call(app, "POST", options, {}, "ci-a")[0] == 403
    assert call(app, "POST", options, {}, "acme-reader")[0] == 200


def test_minting_a_token_names_the_tenants_registered_admins(tmp_path, capsys):
    from opentine import cli

    app = _app(tmp_path)
    mint = ["serve", "token", "mint", "--root", str(tmp_path / "r"), "--tenant", "team"]
    cli.main(mint)
    assert "registered" not in capsys.readouterr().out
    app.service.admin.store.create_tenant("team", "Team", "dev:visitor")
    for extra in ([], ["--json"]):
        with pytest.raises(SystemExit) as refused:
            cli.main([*mint, *extra])
        said = "".join(capsys.readouterr()) + str(refused.value.code)
        assert refused.value.code and "its admins: dev:visitor" in said
    assert len(app.tokens.list("team")) == 1
    capsys.readouterr()
    cli.main([*mint, "--registered"])
    assert "its admins: dev:visitor" in capsys.readouterr().out
