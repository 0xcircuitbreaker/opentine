"""The hub index and result exports built from subscribed feeds (0.99, owner decision D18).

The hub is not a service: it is an index any node rebuilds from the feeds it
subscribes to, so it holds nothing a feed does not. Its policy is the same in
``tine serve`` and in a hosted UI:

* private by default: a feed appears only when its publisher opted in
  (``tine feed publish --list``), and only its ``federated`` verdicts appear;
* report and delist: ``tine hub delist-verdict VERDICT --reason TEXT`` delists the
  verdict from this node's index at once; the feed itself is untouched;
* rechecked: a verdict appears only when the snapshot this node accepted
  still federates it under the node's current trust bundle
  (:mod:`opentine._feed_recheck`), so an edited cache adds nothing;
* deterministic: no clock, no host data, sorted keys and rows, so two
  rebuilds from the same feed state are byte-identical.

:func:`export` writes the same opted-in verdicts as Hugging Face ``.eval_results`` or
Every Eval Ever (EEE) style rows that link back to the verifiable feed entry
(docs/EXPORTS.md). They are exports: ``tine verify`` never reads them.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine import _feed_recheck, _feed_subscribe, _json_shallow
from opentine._feed import FeedError
from opentine.kernel import canonical_json
from opentine.repository._paths import atomic_bytes

FOLDER = "feed-hub"
FORMATS = ("hf-eval-results", "eee")
MAX_REASON = 500


def _delisted_path(store: Path) -> Path:
    return Path(store) / FOLDER / "delisted.json"


def delisted(store: Path) -> dict[str, str]:
    try:
        data = _json_shallow.loads_file(_delisted_path(store).read_bytes())
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, str)} if isinstance(data, dict) else {}


def report(store: Path, verdict: str, reason: str) -> dict[str, Any]:
    if not reason or len(reason) > MAX_REASON or not reason.isprintable():
        raise FeedError("hub.reason", f"a report needs a reason of at most {MAX_REASON} "
                        "printable characters")  # fmt: skip
    rows = {**delisted(store), verdict: reason}
    atomic_bytes(_delisted_path(store), canonical_json(rows) + b"\n")
    return {"command": "feed report", "schema": "tine-cli-feed-hub/1", "ok": True,
            "delisted": verdict, "reason": reason}  # fmt: skip


def _federated(store: Path) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Opted-in feeds' verdicts that both the cache and a recheck call federated."""
    hidden = delisted(store)
    out = []
    for state in _feed_subscribe.states(store):
        if state.get("listed") is not True:
            continue
        still = _feed_recheck.federated(store, state)
        for verdict in state.get("verdicts", []):
            oid = verdict.get("verdict") if isinstance(verdict, dict) else None
            if verdict.get("status") == "federated" and oid in still and oid not in hidden:
                out.append((state, verdict))
    return sorted(out, key=lambda pair: (pair[0]["origin"], pair[1]["verdict"]))


def refused(store: Path) -> list[dict[str, str]]:
    """Listed feeds whose cached ``federated`` verdicts a recheck does not confirm.

    The stored snapshot is missing, edited, no longer the accepted checkpoint, or
    a verdict's signer or witnesses are no longer trusted (an unpinned or
    optimizer key grants nothing): ``tine hub verdicts`` reports each such feed.
    """
    out = []
    for state in _feed_subscribe.states(store):
        cached = {v.get("verdict") for v in state.get("verdicts", [])
                  if isinstance(v, dict) and v.get("status") == "federated"}  # fmt: skip
        if state.get("listed") is True and cached - _feed_recheck.federated(store, state):
            out.append({"origin": str(state.get("origin")), "code": "hub.feed-recheck"})
    return out


def index(store: Path, query: str | None = None) -> dict[str, Any]:
    feeds: dict[str, dict[str, Any]] = {}
    for state, verdict in _federated(store):
        text = canonical_json([verdict["claim"], verdict["target"]]).decode("utf-8")
        if query and query.lower() not in text.lower():
            continue
        feed = feeds.setdefault(state["origin"], {"origin": state["origin"],
                                                   "size": state["size"],
                                                   "witnesses": sorted(state["witnesses"]),
                                                   "verdicts": []})  # fmt: skip
        feed["verdicts"].append({k: verdict[k] for k in ("verdict", "signer", "target", "claim")})
    return {"command": "feed hub", "schema": "tine-cli-feed-hub/1", "ok": True,
            "feeds": list(feeds.values()), "delisted": len(delisted(store))}  # fmt: skip


def index_bytes(store: Path) -> bytes:
    return canonical_json(index(store)) + b"\n"


def _pick(claim: Any, *names: str) -> Any:
    if not isinstance(claim, dict):
        return None
    return next((claim[n] for n in names if n in claim), None)


def export(store: Path, fmt: str, bundle_url: str | None = None) -> dict[str, Any]:
    """Every federated verdict as ``hf-eval-results`` or ``eee`` rows (field names assumed)."""
    if fmt not in FORMATS:
        raise FeedError("export.format", f"format is one of {', '.join(FORMATS)}")
    rows = []
    for state, verdict in _federated(store):
        claim = verdict["claim"]
        link = {"feed": state["origin"], "verdict": verdict["verdict"], "size": state["size"],
                "witnesses": sorted(state["witnesses"]), "signer": verdict["signer"],
                "bundle": bundle_url}  # fmt: skip
        if fmt == "hf-eval-results":
            rows.append({"dataset": _pick(claim, "dataset", "eval"),
                         "task": _pick(claim, "task", "convention"),
                         "metric": _pick(claim, "metric", "scorer"),
                         "value": _pick(claim, "score", "value", "pass_rate"),
                         "source": {"name": "opentine", "verification": link}})  # fmt: skip
        else:
            rows.append({"evaluation_name": _pick(claim, "task", "eval", "convention"),
                         "model": verdict["target"], "dataset": _pick(claim, "dataset"),
                         "metric": _pick(claim, "metric", "scorer"),
                         "score": _pick(claim, "score", "value", "pass_rate"),
                         "provenance": {"tool": "opentine", "verification": link}})  # fmt: skip
    return {"command": "feed export", "schema": "tine-cli-feed-hub/1", "ok": True,
            "format": fmt, "assumed_fields": True, "results": rows}  # fmt: skip


__all__ = ["FORMATS", "delisted", "export", "index", "index_bytes", "refused", "report"]
