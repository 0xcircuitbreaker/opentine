"""Credential shapes recognised anywhere in free text, by their own form.

A stdlib-only leaf split out of ``redaction`` for the module line cap. Each
pattern is bounded or anchored on a fixed vendor prefix, so a scan stays linear
in its input (the round-4 linearity assertion covers ``redact_blob`` end to end).
"""

from __future__ import annotations

import re

from opentine.redact.vendors import VENDOR_NEEDLES, VENDOR_SHAPES

# The first part of a JWT, up to its dot. Past 256 characters it stops before the next
# ``-eyJ`` that can start one itself, so a run of ``eyJ-`` is not read again from each one.
_JWT_HEAD = (
    rb"eyJ(?:[A-Za-z0-9_-]{8,256}"
    rb"|(?=[A-Za-z0-9_-]{8})(?:[A-Za-z0-9_]++|-(?!eyJ[A-Za-z0-9_-]{8}))*+)"
)
# High-confidence secret token shapes, scrubbed regardless of the surrounding field name.
TOKEN_SHAPES = re.compile(
    rb"(?i)\b(?:"
    rb"sk-[A-Za-z0-9_-]{16,}"  # OpenAI / Anthropic style
    # AWS and Google keys are case-sensitive: under (?i) one random base64 string in
    # ~25,000 (a signed-note verifier key, a signature) read as a credential (0.93).
    rb"|(?-i:(?:AKIA|ASIA)[0-9A-Z]{16})"  # AWS access key id, long-lived and STS
    rb"|gh[oprsu]_[A-Za-z0-9]{20,}"  # GitHub tokens
    rb"|github_pat_[A-Za-z0-9_]{22,}"  # GitHub fine-grained PAT
    rb"|xox[baprs]-[A-Za-z0-9-]{10,}"  # Slack tokens
    rb"|xoxe(?:\.xox[bp])?-[0-9]-[A-Za-z0-9-]{20,}"  # Slack refresh / rotating tokens
    rb"|xapp-[0-9]-[A-Za-z0-9-]{20,}"  # Slack app-level token
    rb"|xai-[A-Za-z0-9]{40,}"  # xAI
    rb"|gsk_[A-Za-z0-9]{40,}"  # Groq
    rb"|r8_[A-Za-z0-9]{30,}"  # Replicate
    rb"|pplx-[A-Za-z0-9]{40,}"  # Perplexity
    rb"|ya29\.[A-Za-z0-9_-]{20,}"  # Google OAuth access token
    rb"|GOCSPX-[A-Za-z0-9_-]{20,}"  # Google OAuth client secret
    rb"|whsec_[A-Za-z0-9+/=_]{20,}"  # Stripe / Svix webhook signing secret
    rb"|(?-i:AIza)[0-9A-Za-z_-]{30,}"  # Google API key
    rb"|[rs]k_(?:live|test)_[0-9A-Za-z]{16,}"  # Stripe
    rb"|gl(?:pat|rt|dt|ptt|oas|ft|cbt|soat|imt|agent|ffct)-[0-9A-Za-z_-]{20,}"
    rb"(?:\.[0-9a-z]{2}\.[0-9a-z]{6,12}\b)?"  # GitLab, with the routable form's tail
    rb"|hf_[A-Za-z0-9]{30,}"  # Hugging Face
    rb"|npm_[A-Za-z0-9]{36,}"  # npm
    rb"|pypi-[A-Za-z0-9_-]{40,}"  # PyPI upload token
    rb"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"  # SendGrid
    rb"|hvs\.[A-Za-z0-9_-]{20,}"  # HashiCorp Vault service token
    rb"|" + _JWT_HEAD + rb"\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"  # JWT
    rb"|hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]{20,}"  # Slack webhook
    rb"|discord(?:app)?\.com/api/webhooks/[0-9]{5,}/[A-Za-z0-9_-]{20,}"  # Discord webhook
    # Redaction ruleset 2 (0.35): vendor shapes the first set missed.
    rb"|lsv2_(?:pt|sk)_[A-Za-z0-9_]{30,}"  # LangSmith
    rb"|pcsk_[A-Za-z0-9_]{40,}"  # Pinecone
    rb"|tskey-[a-z]{2,10}-[A-Za-z0-9_-]{20,}"  # Tailscale
    rb"|do[opr]_v1_[0-9a-f]{64}"  # DigitalOcean
    rb"|dapi[0-9a-f]{32}(?:-[0-9]{1,2})?"  # Databricks
    rb"|lin_(?:api|oauth)_[A-Za-z0-9]{32,}"  # Linear
    rb"|dp\.(?:st|ct|sa|scim|audit|pt)\.[A-Za-z0-9_.-]{30,}"  # Doppler
    rb"|ops_eyJ[A-Za-z0-9_=-]{40,}"  # 1Password service account
    rb"|shp(?:at|ca|pa|ss)_[0-9a-f]{32}"  # Shopify
    rb"|vc[pikar]_[A-Za-z0-9]{24,}"  # Vercel
    rb"|AGE-SECRET-KEY-1[0-9A-Z]{58}"  # age identity
    rb"|(?-i:SK)[0-9a-f]{32}"  # Twilio API key
    rb"|api_org_[A-Za-z0-9]{30,}"  # Hugging Face organization
    rb"|sntry[su]_[A-Za-z0-9_=+/-]{40,}"  # Sentry
    rb"|gl(?:sa|c)_[A-Za-z0-9_=+/-]{30,}"  # Grafana
    rb"|NRAK-[A-Z0-9]{27}"  # New Relic
    rb"|ATATT3[A-Za-z0-9_=-]{100,}"  # Atlassian
    rb"|(?:dckr_pat|CCIPAT|bkua|sb_secret|HRKU)[_-][A-Za-z0-9_-]{20,}"  # CI, PaaS
    rb"|(?:ntn|nfp|sbp)_[A-Za-z0-9]{36,}"  # Notion, Netlify, Supabase
    rb"|PMAK-[0-9a-f]{24}-[0-9a-f]{34}"  # Postman
    rb"|sq0csp-[A-Za-z0-9_-]{40,}|(?-i:EAAA)[A-Za-z0-9_-]{60,}"  # Square
    rb"|[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,}"  # Terraform Cloud
    rb"|[0-9]{8,10}:AA[A-Za-z0-9_-]{33}"  # Telegram bot
    rb"|[A-Za-z0-9_~.]{3}8Q~[A-Za-z0-9_~.-]{31,34}"  # Entra ID (Azure AD) client secret
    rb"|[0-9a-f]{32}-us[0-9]{1,2}"  # Mailchimp
    rb"|" + VENDOR_SHAPES + rb")"
)
#: Literal prefilter for TOKEN_SHAPES (``sub_step`` needles): each alternative
#: above contains at least one of these, ASCII-lowercased. A value holding none of
#: them cannot match, so the 50-way alternation never runs on ordinary prose.
#: ``tests/test_redaction_differential.py`` checks every alternative.
TOKEN_NEEDLES = (
    tuple(
        b"sk akia asia gh github_pat_ xox xapp- xai- r8_ pplx- ya29. gocspx- whsec_ aiza k_live_ "
        b"k_test_ gl hf_ npm_ pypi- sg. hvs. eyj hooks.slack.com/ discord lsv2_ tskey- _v1_ dapi "
        b"lin_ dp. shp vc age-secret-key-1 api_org_ sntry nrak- atatt3 dckr_pat ccipat bkua "
        b"sb_secret hrku ntn_ nfp_ sbp_ pmak- sq0csp- eaaa .atlasv1. :aa 8q~ -us".split()
    )
    + VENDOR_NEEDLES
)
#: Prefilters for ``redaction``'s name patterns: every credential compound its
#: ``_NAME`` accepts holds one of NAME_NEEDLES, every header name one of these.
NAME_NEEDLES = tuple(b"key token secret passw passph credential string url dsn".split())
HEADER_NEEDLES = (b"authorization", b"cookie")
# The password in a URL's userinfo ("postgres://admin:PW@db", "https://bob:PW@git"),
# keeping scheme, user and host. Every run is bounded, so the scan stays linear.
# A password may hold "/" (0.88.1: "bob:2/B0...==@db" was kept); ":8080/@scope" is a port.
URL_USERINFO = re.compile(
    rb"(?i)\b([a-z][a-z0-9+.-]{1,20}://[^\s/:@'\"<>]{0,256}:)(?!\d{1,5}/@)"
    rb"([^\s@'\"<>]{1,256})(@)"
)
# A token alone in a URL's userinfo ("https://TOKEN@github.com/…"): a long run with both
# letters and digits, so a user name ("https://alice@host") is kept.
URL_TOKEN = re.compile(
    rb"(?i)\b(https?://)(?=[a-z_-]{0,64}[0-9])(?=[0-9_-]{0,64}[a-z])([a-z0-9_-]{20,256})(@)"
)
# Credential-bearing query parameters: signed-URL signatures and tokens in URLs.
QUERY_SECRET = re.compile(
    rb"(?i)([?&](?:sig|signature|x-amz-signature|x-amz-security-token|x-goog-signature|"
    rb"token|access_token|id_token|api_key|apikey|key|auth|code)=)([^&\s\"'#<>]{8,})"
)
