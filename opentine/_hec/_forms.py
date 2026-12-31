"""The v2 form of a JSON body a derivation reads, made once per decode.

Many events cite the same blob. Its body is parsed and checked the first time it is
read; after that a derivation hashes the kept form. A form that is byte for byte the
body costs no memory. Another is kept if it is at most ``FORM_MAX``
bytes and fits in ``FORMS_MAX`` with those kept before it; one that is not kept is
parsed, and its tokens charged, every time (SPEC "TINEPACK6").
"""

from __future__ import annotations

import hashlib

from opentine._hec import _strict_json as sj
from opentine._hec._core import FORM_MAX, FORMS_MAX

SPLIT_KEYS = ("instructions", "system", "tools")  # = repository._prompt_parts.SPLIT_KEYS


class _NoRoom(Exception):
    pass


class Form:
    """``text`` is the v2 form, or ``tree`` the parsed body when no form was kept.

    ``at`` holds, for each key of :data:`SPLIT_KEYS`, where a member of that name goes in
    ``text``: the start of the first member that sorts at or after it, or the closing brace.
    """

    __slots__ = ("at", "has", "only", "text", "tokens", "tree")

    def __init__(self, tree: dict, tokens: int) -> None:
        self.tokens = tokens
        self.tree: dict | None = tree
        self.text: bytes | None = None
        self.at: dict[str, int] = {}
        self.has = frozenset(k for k in SPLIT_KEYS if k in tree)
        self.only = next(iter(tree)) if len(tree) == 1 else None

    def _tree(self) -> dict:
        assert self.tree is not None, "a form keeps its tree until it has a text"
        return self.tree

    def _spell(self, tree: dict, write, add) -> None:
        at, todo, seen = 0, list(SPLIT_KEYS), 0

        def put(text: str) -> None:
            nonlocal at
            at += len(text)
            add(text)

        put("{")
        for key in sorted(tree):
            if seen:
                put(",")
            while todo and todo[0] <= key:
                self.at[todo.pop(0)] = at
            write(key, put)
            put(":")
            write(tree[key], put, 1)
            seen = 1
        self.at.update(dict.fromkeys(todo, at))
        put("}")

    def keep(self, body: bytes, room: int) -> int:
        """Keep the form if it is the body or fits *room*; the bytes it takes."""
        view, same = memoryview(body), 0  # bytes of the body the form has matched so far
        out: bytearray | None = None

        def fit(piece: bytes) -> None:
            nonlocal out, same
            if out is None:
                if view[same : same + len(piece)] == piece:
                    same += len(piece)
                    return
                if same > room:
                    raise _NoRoom
                out = bytearray(view[:same])
            if len(out) + len(piece) > room:
                raise _NoRoom
            out.extend(piece)

        tree, pieces = self._tree(), sj.Pieces(fit)
        try:
            self._spell(tree, sj.write_v2, pieces.add)
            pieces.flush()
        except _NoRoom:
            self.at.clear()
            return 0
        # a v2 form that ends early never matched the body, which is one JSON value
        self.text, self.tree = (body if out is None else bytes(out)), None
        return 0 if out is None else len(out)

    def member(self, key: str, add_text, add_bytes) -> None:
        """``"key":value`` of a form whose only member is *key*."""
        if self.text is not None:
            add_bytes(memoryview(self.text)[1:-1])
            return
        sj.write_v2(key, add_text)
        add_text(":")
        sj.write_v2(self._tree()[key], add_text, 1)

    def feed(self, parts: dict[str, Form], add_text, add_bytes) -> None:
        """The form with the members of *parts* merged in, in v2 key order."""
        if self.text is None:
            sep, tree = "{", self._tree()
            for key in sorted([*tree, *parts]):
                add_text(sep)
                if key in parts:
                    parts[key].member(key, add_text, add_bytes)
                else:
                    sj.write_v2(key, add_text)
                    add_text(":")
                    sj.write_v2(tree[key], add_text, 1)
                sep = ","
            add_text("}" if sep == "," else "{}")
            return
        view, end, done = memoryview(self.text), len(self.text) - 1, 0
        for key in sorted(parts):
            at = self.at[key]
            if at > done:
                add_bytes(view[done:at])
                done = at
            if at == end and (end > 1 or key != min(parts)):
                add_text(",")
            parts[key].member(key, add_text, add_bytes)
            if at < end:
                add_text(",")
        add_bytes(view[done:])


def read(o, ctx) -> Form:
    """The form of blob *o*, charged as if its body were read and parsed again."""
    if o.memo is not None and "form" in o.memo:
        form = o.memo["form"]
        ctx.charge(len(o.body))
        ctx.hold(form.tokens)
        return form
    before = ctx.tokens
    tree = sj.load(o.body, ctx, blob=True)
    form = Form(tree, ctx.tokens - before)
    ctx.forms += form.keep(o.body, min(FORM_MAX, FORMS_MAX - ctx.forms))
    if form.text is not None:
        ctx.remember(o, "form", form)
    return form


class Hash:
    """sha256 over text and byte pieces, each charged to the work meter before it is hashed."""

    def __init__(self, ctx) -> None:
        self._ctx, self._sha = ctx, hashlib.sha256()
        self._pieces = sj.Pieces(self._feed)
        self.text = self._pieces.add

    def _feed(self, piece) -> None:
        self._ctx.charge(len(piece))
        self._sha.update(piece)

    def raw(self, piece) -> None:
        self._pieces.flush()
        self._feed(piece)

    def value(self, v) -> None:
        sj.write_v2(v, self.text, 1)

    def hexdigest(self) -> str:
        self._pieces.flush()
        return self._sha.hexdigest()
