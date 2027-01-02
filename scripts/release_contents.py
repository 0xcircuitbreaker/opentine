"""What a release archive may never hold: agent settings folders and provider keys.

``check_release_inventory.py`` applies both rules to every member of the sdist and the
wheel, tracked or not. A finding names the file and the kind of key, never the key. Keys
written for tests and docs pass when they are plainly made up: they spell a word such as
``FAKE``, count (``012345``, ``a1b2c3d4e5f6``) or hold only short words.
"""

from __future__ import annotations

import re

from opentine._rewind_names import AGENT_CONFIG, AGENT_PATHS, AGENT_SUFFIXES

#: Agent, editor and shell settings, and files that hold logins.
PRIVATE_NAMES = (
    frozenset(AGENT_CONFIG)
    | {".env", ".netrc", ".pypirc", ".aws", ".git-credentials"}
    | {f"id_{kind}" for kind in ("rsa", "dsa", "ecdsa", "ecdsa_sk", "ed25519", "ed25519_sk")}
)
_ENV_TEMPLATES = (".example", ".sample", ".template")

_KEYS = (
    ("Kimi", rb"sk-kimi-[A-Za-z0-9_-]{16,}"),
    ("Anthropic", rb"sk-ant-[A-Za-z0-9_-]{16,}"),
    ("OpenAI-style", rb"sk-[A-Za-z0-9_-]{20,}"),
    ("AWS", rb"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    ("GitHub", rb"gh[oprsu]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,}"),
    ("GitLab", rb"glpat-[A-Za-z0-9_-]{20,}"),
    ("Google", rb"AIza[0-9A-Za-z_-]{30,}"),
    ("Groq", rb"gsk_[A-Za-z0-9]{40,}"),
    ("Hugging Face", rb"hf_[A-Za-z0-9]{30,}"),
    ("npm", rb"npm_[A-Za-z0-9]{36,}"),
    ("Perplexity", rb"pplx-[A-Za-z0-9]{40,}"),
    ("PyPI", rb"pypi-[A-Za-z0-9_-]{40,}"),
    ("Replicate", rb"r8_[A-Za-z0-9]{30,}"),
    ("Slack", rb"xox[baprs]-[A-Za-z0-9-]{20,}"),
    ("Stripe", rb"[rs]k_live_[0-9A-Za-z]{16,}"),
    ("xAI", rb"xai-[A-Za-z0-9]{40,}"),
)
#: Where a key may begin: not inside a word, and after an escape of JSON, a URL or a program.
_START = (
    rb"(?:(?<![A-Za-z0-9])|(?<=\\[abefnrtv0])|(?<=\\x[0-9A-Fa-f]{2})|(?<=\\u[0-9A-Fa-f]{4})"
    rb"|(?<=%[0-9A-Fa-f]{2}))"
)
#: Text in two or four bytes a character (UTF-16, UTF-32), in either byte order.
_WIDE = re.compile(rb"(?:[\x20-\x7e]\0{1,3}){16,}[\x20-\x7e]?")
_KEY = re.compile(_START + rb"(?:" + b"|".join(b"(" + shape + b")" for _, shape in _KEYS) + b")")
_MADE_UP = re.compile(r"fake|example|secret|qwerty|placeholder|redacted")
_RUN = 6  # characters that repeat or count
_LONG_PIECE = re.compile(r"[a-z0-9]{13}")
#: A piece of a key that is no word: at least six characters of more than one kind.
_MIXED_PIECE = re.compile(
    r"(?<![A-Za-z0-9])(?!(?:[A-Z]?[a-z]+|[A-Z]+|[0-9]+)(?![A-Za-z0-9]))[A-Za-z0-9]{6}"
)


def _counts(text: str) -> bool:
    """Whether six characters of *text* in a row, or every 2nd or 3rd, repeat or count."""
    for step in (1, 2, 3):
        for at in range(len(text) - step * (_RUN - 1)):
            codes = [ord(c) for c in text[at : at + step * _RUN : step]]
            if {b - a for a, b in zip(codes, codes[1:], strict=False)} in ({0}, {1}, {-1}):
                return True
    return False


def made_up(key: str) -> bool:
    """Whether *key* was plainly written by hand; fewer than 1 in 1,000 generated ones is."""
    low = key.lower()
    words = not _LONG_PIECE.search(low) and not _MIXED_PIECE.search(key)
    return bool(_MADE_UP.search(low)) or words or _counts(low)


def private_name(parts: tuple[str, ...]) -> str | None:
    """The part of a member path that is agent or login configuration, if any."""
    low = tuple(part.lower() for part in parts)
    for at, (part, name) in enumerate(zip(parts, low, strict=True)):
        if name in PRIVATE_NAMES or name.endswith(AGENT_SUFFIXES):
            return part
        if name.startswith(".env.") and not name.endswith(_ENV_TEMPLATES):
            return part
        if found := next((p for p in AGENT_PATHS if low[at : at + len(p)] == p), None):
            return "/".join(parts[at : at + len(found)])
    return None


def key_kind(body: bytes) -> str | None:
    """The provider of the first key in *body* that does not look made up."""
    wide = b"\n".join(found[0].replace(b"\0", b"") for found in _WIDE.finditer(body))
    for text in (body, wide):
        for found in _KEY.finditer(text):
            if found.lastindex and not made_up(found[0].decode("ascii")):
                return _KEYS[found.lastindex - 1][0]
    return None


__all__ = ["PRIVATE_NAMES", "key_kind", "made_up", "private_name"]
