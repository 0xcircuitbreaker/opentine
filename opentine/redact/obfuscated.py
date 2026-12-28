"""Credentials disguised from the shape scan, and high-entropy values under key names.

A stdlib-only leaf for the module line cap. Two scan steps:

* :func:`disguised_edits` finds a token-character run that carries URL escapes
  (``sk%2Dant-…``), invisible format characters (``ghp_\\u200babc…``) or
  fullwidth letters, normalizes it (zero-width removed, NFKC, percent-decoded)
  and redacts the whole run when the normalized text holds a known token shape.
* :func:`entropy_edits` redacts a long, mixed-alphabet, high-entropy value assigned
  to a key-ish name the name rules do not list (``ACME_SIGNKEY: Xy9…``,
  ``mykey = Xy9…``), the fallback for vendors with no fixed prefix.

Every pattern is a single bounded run, so a scan stays linear in its input.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from urllib.parse import unquote

from opentine.redact.edits import Edit
from opentine.redact.shapes import TOKEN_SHAPES

#: Version of the credential rules a run was redacted under, recorded in its
#: ``RedactionPolicy``. Runs without it predate 0.35 (ruleset 1); both verify.
REDACTION_RULESET = "opentine-redaction/2"

# Invisible format characters: zero-width, direction marks and embeddings,
# invisible operators, the Mongolian vowel separator, BOM and soft hyphen.
_INVISIBLE = (
    "\u180e\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
    "\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad"
)
_HIDDEN = rb"\xe1\xa0\x8e|\xe2\x80[\x8b-\x8f\xaa-\xae]|\xe2\x81[\xa0-\xa4]|\xef\xbb\xbf|\xc2\xad"
# Token characters, URL escapes, invisible characters and fullwidth ASCII bytes.
_RUN = re.compile(
    rb"(?:[A-Za-z0-9_.~+/=-]|%[0-9A-Fa-f]{2}|"
    + _HIDDEN
    + rb"|\xef\xbc[\x81-\xbf]|\xef\xbd[\x80-\x9e]){16,4096}"
)
_DISGUISE = re.compile(rb"%[0-9A-Fa-f]{2}|\xef[\xbc\xbd]|" + _HIDDEN)
_ZW_TABLE = {ord(char): None for char in _INVISIBLE}


def _normalized(run: bytes) -> bytes:
    text = unicodedata.normalize("NFKC", run.decode("utf-8").translate(_ZW_TABLE))
    for _ in range(3):  # double-encoded escapes (``%252d``) decode one layer at a time
        text = unquote(text).translate(_ZW_TABLE)
    return text.encode("utf-8", "replace")


def disguised_edits(value: bytes) -> list[Edit]:
    edits: list[Edit] = []
    for match in _RUN.finditer(value):
        run = match.group(0)
        if _DISGUISE.search(run) and TOKEN_SHAPES.search(_normalized(run)):
            edits.append((match.start(), match.end(), b"[REDACTED]"))
    return edits


# A name with a key-ish word, its separator (optionally quoted), and a value run.
_KEYED = re.compile(
    rb"(?<![A-Za-z0-9_.:-])([A-Za-z][A-Za-z0-9_.-]{0,63})([\"']?[ \t]{0,3}[:=][ \t]{0,3}[\"']?)"
    rb"([A-Za-z0-9+/_.=-]{20,512})(?![A-Za-z0-9+/_.=(\[-])"
)
_KEYISH = re.compile(r"(?i)key|token|secret|auth|passw|pwd|cred")
# Names that hold public or non-secret identifiers despite the key-ish word.
_BENIGN = re.compile(
    r"(?i)public|pub_|publishable|idempotency|cache|sort|primary|foreign|partition|"
    r"_id$|hash|digest|fingerprint|checksum|keyword|tokens?_?(?:count|usage)|^key_?id"
)


def _entropy(text: bytes) -> float:
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


# A name that says credential outright: hex under it is one too. A bare ``key`` may be a
# public key or a digest, and a page or cache token is an identifier.
_CREDENTIAL = re.compile(
    r"(?i)(?:^|[_.-])(?:token|secret|password|passwd)$|(?:api|access|service|secret|private|auth)"
    r"[_-]?key$"
)
_NOT_ONE = re.compile(r"(?i)page|next|continu|cursor|sync|trace|csrf|cancel")
_HEX = re.compile(rb"(?=[0-9]*[a-f])(?=[a-f]*[0-9])[0-9a-f]{32,128}")


def _hex_secret(name: str, raw: bytes) -> bool:
    """Lowercase hex, whole or after a short vendor prefix (``acme_3f2a…``)."""
    if not _CREDENTIAL.search(name) or _NOT_ONE.search(name):
        return False
    head, _, tail = raw.rpartition(b"_") if b"_" in raw else raw.rpartition(b"-")
    return bool(_HEX.fullmatch(tail)) and len(head) <= 16


def _secretish(raw: bytes) -> bool:
    if not (re.search(rb"[a-z]", raw) and re.search(rb"[A-Z]", raw) and re.search(rb"[0-9]", raw)):
        return False  # hex digests, words and paths are single- or two-class
    if raw.count(b".") + raw.count(b"/") > 2:
        return False  # dotted module paths, file paths
    return _entropy(raw) >= 4.0


def entropy_edits(value: bytes) -> list[Edit]:
    edits: list[Edit] = []
    for match in _KEYED.finditer(value):
        name = match.group(1).decode("ascii")
        if not _KEYISH.search(name) or _BENIGN.search(name):
            continue
        if _secretish(match.group(3)) or _hex_secret(name, match.group(3)):
            edits.append((match.start(3), match.end(3), b"[REDACTED]"))
    return edits


__all__ = ["REDACTION_RULESET", "disguised_edits", "entropy_edits"]
