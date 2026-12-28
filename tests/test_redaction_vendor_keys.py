"""Vendor key formats, credentials in argument lists, and a miss ceiling per context.

Every value is made up from a seeded generator, and vendor prefixes are split so
push-time secret scanning never sees a joined one.
"""

from __future__ import annotations

import json
import random
import string

import pytest

from opentine.commands.record import build_run
from opentine.redact.shapes import TOKEN_NEEDLES, TOKEN_SHAPES
from opentine.redact.vendors import SHORT_SHAPES
from opentine.redaction import redact_blob, redact_text, redact_value
from opentine.tools._env_scrub import _sensitive

_RNG = random.Random(99)
_ALNUM = string.ascii_letters + string.digits
_LOWER = string.ascii_lowercase + string.digits


def _body(n: int, alphabet: str = _ALNUM) -> str:
    # The first characters hold every class a lookahead asks for, whatever the seed gives.
    fixed = "".join(c for c in "a7" if c in alphabet)
    return fixed + "".join(_RNG.choice(alphabet) for _ in range(n - len(fixed)))


def _hex(n: int) -> str:
    return _body(n, "0123456789abcdef")


KEYS = {
    "tavily": "tv" + "ly-dev-" + _body(32),
    "fireworks": "f" + "w_" + _body(24),
    "cerebras": "cs" + "k-" + _body(48, _LOWER),
    "nvidia": "nv" + "api-" + _body(64),
    "elevenlabs": "s" + "k_" + _hex(48),
    "bedrock": "AB" + "SK" + _body(128),
    "openai-session": "se" + "ss-" + _body(40),
    "google": "A" + "Q.Ab8" + _body(47),
    "wandb": "wandb" + "_v1_" + _body(77),
    "firecrawl": "f" + "c-" + _hex(32),
    "figma": "fi" + "gd_" + _body(40),
    "airtable": "pa" + "t" + _body(14) + "." + _hex(64),
    "planetscale": "pscale" + "_tkn_" + _body(43),
    "neon": "na" + "pi_" + _body(64, _LOWER),
    "cloudflare": "cf" + "ut_" + _body(40) + _hex(8),
    "fly": "fo" + "1_" + _body(43),
    "fly-macaroon": "Fly" + "V1 fm2_" + _body(120),
    "sourcegraph": "sg" + "p_" + _hex(16) + "_" + _hex(40),
    "posthog": "ph" + "x_" + _body(43),
    "resend": "r" + "e_" + _body(8) + "_" + _body(24),
    "mapbox": "sk" + ".eyJ" + _body(80) + "." + _body(22),
    "bitbucket": "AT" + "BB" + _body(32),
    "bitbucket-token": "ATC" + "TT3" + _body(180),
    "rubygems": "ruby" + "gems_" + _hex(48),
    "crates": "ci" + "o" + _body(32),
    "artifactory": "AK" + "Cp" + _body(69),
    "docker-org": "dckr" + "_oat_" + _body(32),
    "pulumi": "pu" + "l-" + _hex(40),
    "prefect": "pn" + "u_" + _body(36, _LOWER),
    "clickhouse": "4b" + "1d" + _body(38),
    "readme": "rd" + "me_" + _body(70, _LOWER),
    "vault-batch": "hv" + "b." + _body(90),
    "vault-recovery": "hv" + "r." + _body(90),
    "gitlab-routable": "gl" + "pat-" + _body(27) + ".01." + _body(9, _LOWER),
    "discord": "MTIz" + "NDU2" * 5 + "." + _body(6) + "." + _body(38),
}
#: Formats with no fixed part: only their name or place can give them away.
SHAPELESS = {"hex-key": _hex(32), "hex-key-64": _hex(64), "prefixed-hex": "acme_" + _hex(40)}
CONTEXTS = {
    "bare text": lambda s: f"the tool printed {s} and then stopped",
    "env line": lambda s: f"SERVICE_API_KEY={s}\n",
    "service key": lambda s: f"MY_SERVICE_KEY={s}\n",
    "bearer": lambda s: f'curl -H "Authorization: Bearer {s}" https://x',
    "json": lambda s: json.dumps({"api_key": s}),
    "yaml": lambda s: f"token: {s}\n",
    "python": lambda s: f'client = Client(token="{s}")',
}


@pytest.mark.parametrize("context", sorted(CONTEXTS))
def test_no_vendor_key_survives_in_any_context(context):
    samples = KEYS if context == "bare text" else {**KEYS, **SHAPELESS}
    kept = [name for name, key in samples.items()
            if key[-16:] in redact_text(CONTEXTS[context](key))]  # fmt: skip
    assert kept == []


def test_every_vendor_shape_has_a_literal_to_prefilter_on():
    for name, key in KEYS.items():
        raw = key.encode()
        if SHORT_SHAPES.search(raw):
            continue
        assert TOKEN_SHAPES.search(raw), name
        assert any(needle in raw.lower() for needle in TOKEN_NEEDLES), name


@pytest.mark.parametrize("text", [
    "fc-cache -fv; fc-0123456789abcdef is short",
    "call napi_create_external_arraybuffer(env, data) and napi_get_value_string_utf8",
    "re_compile_pattern re_12345678_short pul-request pat.example ciohello",
    "from cioexchangeratesconfigurationdefault import x",
    "MyLongModuleNameForThings.models.some_function_name_longer_than_that()",
    "token: 0123456789", "next_page_token: " + "0a" * 20, "cache_key: " + "0a" * 32,
    "public_key: " + "0a" * 32, "key: " + "0a" * 32, "token_id: " + "0a" * 16,
    "commit " + "0a" * 20, "https://alice@host.example/x", "https://a-long-user-name-here@host/x",
    "sshpass is a program",
])  # fmt: skip
def test_ordinary_text_is_kept(text):
    assert redact_text(text) == text


def test_credentials_are_seen_beside_the_flag_before_them():
    pw = "hunter2-Fake"
    cases = [
        (["curl", "-u", f"bob:{pw}", "https://x"], ["curl", "-u", "bob:[REDACTED]", "https://x"]),
        (["curl", "--proxy-user", f"bob:{pw}"], ["curl", "--proxy-user", "bob:[REDACTED]"]),
        (["curl", f"-ubob:{pw}"], ["curl", "-ubob:[REDACTED]"]),
        (["tool", "--password", pw], ["tool", "--password", "[REDACTED]"]),
        (["sudo", "/usr/bin/sshpass", "-p", pw, "ssh", "h"],
         ["sudo", "/usr/bin/sshpass", "-p", "[REDACTED]", "ssh", "h"]),
        (["mysql", f"-p{pw}", "db"], ["mysql", "-p[REDACTED]", "db"]),
        (["redis-cli", "-a", pw], ["redis-cli", "-a", "[REDACTED]"]),
        (["docker", "login", "-u", "me", "-p", pw], ["docker", "login", "-u", "me", "-p",
                                                    "[REDACTED]"]),
    ]  # fmt: skip
    for given, wanted in cases:
        assert redact_value(given) == wanted
        assert redact_value({"argv": tuple(given)}) == {"argv": tuple(wanted)}
        run = build_run(given, [], 0)
        assert run.metadata["record"]["command"] == wanted
        assert pw not in run.user_prompt


@pytest.mark.parametrize("argv", [
    ["docker", "run", "-u", "1000:1000", "-p", "8080:80", "image"],
    ["grep", "-u", "http://host/x"], ["python", "-u", "main.py"], ["tool", "--token", "--json"],
    ["mkdir", "-p", "dir"], ["login", "-p", "x"], ["-u"], ["a", 1, "-u", "b:c"],
])  # fmt: skip
def test_ordinary_arguments_are_kept(argv):
    assert redact_value(argv) == argv


@pytest.mark.parametrize("text,secret", [
    ("curl -ubob:hunter2fake https://x", "hunter2fake"),
    ("sshpass -p hunter2fake ssh h", "hunter2fake"),
    ("sshpass -phunter2fake ssh h", "hunter2fake"),
    ("git clone https://a1b2c3d4e5f6a7b8c9d0e1f2@github.com/x/y", "a1b2c3d4e5f6a7b8c9d0e1f2"),
])  # fmt: skip
def test_credentials_in_command_text(text, secret):
    assert secret not in redact_text(text)
    quoted = json.dumps({"cmd": text})
    assert secret not in redact_blob(quoted.encode()).decode()
    json.loads(redact_blob(quoted.encode()))


def test_the_environment_scrub_knows_the_same_keys():
    assert [name for name, key in KEYS.items() if not _sensitive("SERVICE", key)] == []
    for name in ("CI_JOB_JWT", "STRIPE_SK", "AZURE_STORAGE_SAS", "PASSCODE", "SVC_PWORD"):
        assert _sensitive(name, "opaque"), name
    for name in ("PATH", "HOME", "LANG", "TASK", "DISK", "MASK", "NASA"):
        assert not _sensitive(name, "opaque"), name
