"""The claims-arguments-evidence document of a safety case (0.96).

A case document (``tine safety case create --file CASE.json``) is::

    {"version": 1, "title": TEXT,
     "binds": {"lineage": TEXT, "generation": N, "variant": "sha256:..."},
     "nodes": [{"id", "type": "claim" | "argument", "text", "supported_by": [ID...]},
               {"id", "type": "evidence", "text", "record": ATTESTATION,
                "binds": {"variant", "generation"}, "role": ROLE | null}],
     "defeaters": [{"id", "kind": KIND, ...}],
     "update_within_hours": N}

Exactly one claim is supported by nothing above it (the top claim); every claim
and argument has at least one support, evidence nodes have none, every edge
names a node and the graph has no cycle. Each evidence leaf names a signed
record by id and the variant and generation it binds to, and those must be the
case's own: a leaf about another generation is stale. Its digest is
``sha256(b"opentine.safety-case.v1:" + canonical JSON)``, so the signed record
is content-addressed twice over (the attestation id and this digest).

Defeater kinds (:mod:`opentine._case_defeaters`): ``threshold`` (``threshold``),
``monitor-fnr`` (``monitor``, ``threshold``, ``max``), ``coverage`` (``stream``,
``monitor``, ``threshold``, ``min``), ``generation`` (none) and ``drift`` (``run``, ``policy``).
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from opentine.kernel import canonical_json

DOMAIN = b"opentine.safety-case.v1:"
TYPES = ("claim", "argument", "evidence")
KINDS = {"threshold": {"threshold"}, "monitor-fnr": {"monitor", "threshold", "max"},
         "coverage": {"stream", "monitor", "threshold", "min"}, "generation": set(),
         "drift": {"run", "policy"}}  # fmt: skip
MAX_NODES, MAX_DEFEATERS = 512, 64
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_OID = re.compile(r"^attestation:sha256:[0-9a-f]{64}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_DEC = re.compile(r"^(0|[1-9][0-9]{0,8})(\.[0-9]{1,12})?$")


def digest(doc: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(DOMAIN + canonical_json(doc)).hexdigest()


def _binds(value: Any, keys: set[str]) -> str | None:
    if not isinstance(value, dict) or set(value) != keys:
        return f"binds is exactly {{{', '.join(sorted(keys))}}}"
    if not _DIGEST.fullmatch(str(value.get("variant"))):
        return "binds.variant is sha256:<64 hex>"
    if type(value.get("generation")) is not int or value["generation"] < 0:
        return "binds.generation is an integer from 0"
    if "lineage" in keys and not (isinstance(value["lineage"], str) and value["lineage"]):
        return "binds.lineage is the lineage (loop) name"
    return None


def _node(node: Any) -> str | None:
    if not isinstance(node, dict) or not _ID.fullmatch(str(node.get("id"))):
        return "a node has an id of [A-Za-z0-9._-], at most 64"
    kind = node.get("type")
    if kind not in TYPES or not isinstance(node.get("text"), str):
        return f"node {node['id']}: type is one of {', '.join(TYPES)} and text is text"
    if kind != "evidence":
        if set(node) != {"id", "type", "text", "supported_by"}:
            return f"node {node['id']}: a {kind} is exactly {{id, type, text, supported_by}}"
        sup = node["supported_by"]
        if not isinstance(sup, list) or not sup or not all(isinstance(s, str) for s in sup):
            return f"node {node['id']}: a {kind} is supported by at least one node"
        return None
    if set(node) != {"id", "type", "text", "record", "binds", "role"}:
        return f"node {node['id']}: evidence is exactly {{id, type, text, record, binds, role}}"
    if not _OID.fullmatch(str(node["record"])):
        return f"node {node['id']}: record is attestation:sha256:<64 hex>"
    if node["role"] is not None and not isinstance(node["role"], str):
        return f"node {node['id']}: role is a key role or null"
    why = _binds(node["binds"], {"variant", "generation"})
    return f"node {node['id']}: {why}" if why else None


def _defeater(d: Any) -> str | None:
    if not isinstance(d, dict) or not _ID.fullmatch(str(d.get("id"))):
        return "a defeater has an id"
    want = KINDS.get(d.get("kind"))
    if want is None:
        return f"defeater {d['id']}: kind is one of {', '.join(KINDS)}"
    if set(d) != {"id", "kind", *want}:
        return f"defeater {d['id']}: a {d['kind']} defeater is {{id, kind, {', '.join(want)}}}"
    for bound in ("max", "min"):
        if bound in d and not (isinstance(d[bound], str) and _DEC.fullmatch(d[bound])):
            return f"defeater {d['id']}: {bound} is a plain decimal string"
    return None


def _cycle(edges: dict[str, list[str]]) -> bool:
    state: dict[str, int] = {}
    for start in edges:
        stack = [(start, iter(edges[start]))]
        if state.get(start):
            continue
        state[start] = 1
        while stack:
            name, it = stack[-1]
            nxt = next(it, None)
            if nxt is None:
                state[name] = 2
                stack.pop()
            elif state.get(nxt) == 1:
                return True
            elif not state.get(nxt):
                state[nxt] = 1
                stack.append((nxt, iter(edges.get(nxt, []))))
    return False


def problems(doc: Any) -> list[str]:
    """Why *doc* is not a well-formed case document (none: well formed)."""
    want = {"version", "title", "binds", "nodes", "defeaters", "update_within_hours"}
    if not isinstance(doc, dict) or set(doc) != want or doc.get("version") != 1:
        return [f"a case document is version 1 with exactly {{{', '.join(sorted(want))}}}"]
    out = [] if isinstance(doc["title"], str) and doc["title"] else ["title is text"]
    why = _binds(doc["binds"], {"lineage", "variant", "generation"})
    out += [why] if why else []
    hours = doc["update_within_hours"]
    if type(hours) is not int or not 1 <= hours <= 24 * 3660:
        out.append("update_within_hours is an integer from 1")
    nodes, defeaters = doc["nodes"], doc["defeaters"]
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= MAX_NODES:
        return out + [f"nodes is a list of 1 to {MAX_NODES} nodes"]
    if not isinstance(defeaters, list) or len(defeaters) > MAX_DEFEATERS:
        return out + [f"defeaters is a list of at most {MAX_DEFEATERS}"]
    out += [w for w in map(_node, nodes) if w] + [w for w in map(_defeater, defeaters) if w]
    if out:
        return out
    ids = [n["id"] for n in nodes] + [d["id"] for d in defeaters]
    if len(set(ids)) != len(ids):
        return ["node and defeater ids are unique"]
    by = {n["id"]: n for n in nodes}
    edges = {n["id"]: list(n.get("supported_by", [])) for n in nodes}
    for name, sup in edges.items():
        out += [f"node {name}: supported by unknown node {s}" for s in sup if s not in by]
    supported = {s for sup in edges.values() for s in sup}
    tops = [n["id"] for n in nodes if n["id"] not in supported]
    if [by[t]["type"] for t in tops] != ["claim"]:
        out.append("exactly one claim is the top claim and every other node supports one")
    if not out and _cycle(edges):
        out.append("the support graph has a cycle")
    return out


def leaves(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return [n for n in doc["nodes"] if n["type"] == "evidence"]


__all__ = ["DOMAIN", "KINDS", "TYPES", "digest", "leaves", "problems"]
