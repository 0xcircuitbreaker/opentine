"""More vendor credential shapes, one alternative each (joined into ``shapes.TOKEN_SHAPES``).

A stdlib-only leaf for the module line cap. Every alternative starts with a fixed
vendor prefix and has the vendor's length or a high minimum, so an ordinary word,
path or identifier that shares the prefix is kept: ``fc-`` needs 32 hex digits after
it, ``re_`` runs of exactly 8 and 24 characters.
"""

from __future__ import annotations

import re

VENDOR_SHAPES = (
    rb"tvly-(?:dev-|prod-)?[A-Za-z0-9]{24,}"  # Tavily
    rb"|fw_(?=[A-Za-z]*[0-9])[A-Za-z0-9]{22,}"  # Fireworks
    rb"|csk-[a-z0-9]{40,}"  # Cerebras
    rb"|nvapi-[A-Za-z0-9_-]{40,}"  # NVIDIA
    rb"|sk_[0-9a-f]{48}"  # ElevenLabs
    rb"|(?-i:ABSK)[A-Za-z0-9+/]{80,}={0,2}"  # Amazon Bedrock API key
    rb"|sess-[A-Za-z0-9]{40,}"  # OpenAI session
    rb"|(?-i:AQ\.Ab)[A-Za-z0-9_-]{40,}"  # Google API key, newer form
    rb"|wandb_v1_[A-Za-z0-9_]{60,}"  # Weights & Biases
    rb"|fc-[0-9a-f]{32}"  # Firecrawl
    rb"|figd_[A-Za-z0-9_-]{36,}"  # Figma
    rb"|pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.=-]{32,}"  # PlanetScale
    rb"|napi_[a-z0-9]{40,}"  # Neon
    rb"|cf(?:ut|at|k)_[A-Za-z0-9]{40}[0-9a-f]{8}"  # Cloudflare
    rb"|fo1_[A-Za-z0-9_-]{40,}"  # Fly.io
    rb"|FlyV1 fm[0-9][a-z]?_[A-Za-z0-9+/=,_-]{60,}"  # Fly.io macaroon
    rb"|sgp_[A-Za-z0-9_]{40,}"  # Sourcegraph, Segment
    rb"|phx_[A-Za-z0-9]{40,}"  # PostHog personal key
    rb"|sk\.eyJ[A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{20,}"  # Mapbox secret token
    rb"|(?-i:ATBB)[A-Za-z0-9]{32}|(?-i:ATCTT3)[A-Za-z0-9_=-]{60,}"  # Bitbucket
    rb"|rubygems_[0-9a-f]{48}"  # RubyGems
    rb"|(?-i:AKCp)[A-Za-z0-9]{60,}|(?-i:cmVmdGtu)[A-Za-z0-9]{50,}"  # Artifactory
    rb"|dckr_oat_[A-Za-z0-9_-]{32,}"  # Docker organization token
    rb"|pul-[0-9a-f]{40}"  # Pulumi
    rb"|pn[bu]_[A-Za-z0-9]{36}"  # Prefect
    rb"|(?-i:4b1d)[A-Za-z0-9]{38}(?![A-Za-z0-9_])"  # ClickHouse Cloud
    rb"|rdme_[a-z0-9]{60,}"  # ReadMe
    rb"|hv[br]\.[A-Za-z0-9_-]{60,}"  # HashiCorp Vault batch and recovery tokens
)
#: Shapes whose fixed part is too common a word to prefilter on (``pat``, ``re_``,
#: ``cio``), kept out of the long alternation so ordinary prose never runs it.
SHORT_SHAPES = re.compile(
    rb"\b(?:"
    rb"pat[A-Za-z0-9]{14}\.[0-9a-f]{64}"  # Airtable
    rb"|re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}"  # Resend
    rb"|cio(?=[a-z]*[A-Z0-9])[A-Za-z0-9]{32}"  # crates.io
    # Discord bot: base64 of a numeric id (each group of four starts M, N or O).
    rb"|(?:[MNO][A-Za-z0-9]{3}){6}[A-Za-z0-9]{0,3}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}"
    rb")(?![A-Za-z0-9_])"
)
#: One literal per alternative of VENDOR_SHAPES, lowercased (see ``shapes.TOKEN_NEEDLES``).
VENDOR_NEEDLES = tuple(
    b"tvly- fw_ csk- nvapi- absk sess- aq.ab wandb_v1_ fc- figd_ pscale_ napi_ cfut_ cfat_ "
    b"cfk_ fo1_ flyv1 sgp_ phx_ sk.eyj atbb atctt3 rubygems_ akcp cmvmdgtu dckr_oat_ "
    b"pul- pnb_ pnu_ 4b1d rdme_ hvb. hvr.".split()
)

__all__ = ["SHORT_SHAPES", "VENDOR_NEEDLES", "VENDOR_SHAPES"]
