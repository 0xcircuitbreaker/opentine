"""Fail when a price card is about to go stale, before anyone is billed by it.

    python scripts/check_pricing_catalog.py [CATALOG] [--at YYYY-MM-DD]

Reads one catalog, offline, and looks 45 days ahead of the given date (default: today,
UTC). It reports:

* ``ends``      a card ends, and no card takes over for one of its names;
* ``promise``   a date until which a provider promised a price, or a date by which a
                card must be read again, is near or past;
* ``default``   a model opentine uses by default is about to be shut down;
* ``unchecked`` a price nobody has read for more than 60 days;
* ``future``    the catalog, or a card's ``verified_at``, is dated after the given date;
* ``date``      a card carries a date that is not a date;
* ``exception`` an exception that has expired or is not complete.

``scripts/pricing_exceptions.json`` lists the findings a person has looked at and
accepted. Each needs a reason and its own last day, ``until``. The signing script runs
this check first and signs nothing that fails.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from opentine.billing import BUNDLED_CATALOG, RateCard  # noqa: E402

EXCEPTIONS = ROOT / "scripts" / "pricing_exceptions.json"
LOOK_AHEAD = timedelta(days=45)
MAX_AGE = timedelta(days=60)
#: The model is gone, or gone for everyone without a private contract. Its card stays, so
#: that older runs can still be priced, but nobody needs to read the price again.
RETIRED = ("shutdown_date", "public_tier_shutdown")
CLOSED = ("model-retired", "model-removed", "scheduled-removal")
PROMISES = ("guaranteed_through", "review_by")


@dataclass(frozen=True)
class Problem:
    kind: str
    card: str
    detail: str

    def __str__(self) -> str:
        return f"{self.kind}: {self.card}: {self.detail}"


def _names(card: RateCard) -> set[str]:
    return {name.casefold() for name in (card.model, *card.aliases)}


def _dates(card: RateCard, problems: list[Problem]) -> dict[str, date]:
    found: dict[str, date] = {}
    for field in (*RETIRED, *PROMISES):
        value = card.metadata.get(field)
        if value is None:
            continue
        try:
            found[field] = date.fromisoformat(value)
        except (TypeError, ValueError):
            problems.append(Problem("date", card.id, f"{field} is {value!r}"))
    return found


def _ends(card: RateCard, cards: list[RateCard], at: date) -> Iterable[Problem]:
    """A name this card prices that has no price the day after the card ends."""
    last = card.effective_until
    if last is None or last > at + LOOK_AHEAD or card.metadata.get("closed_reason") in CLOSED:
        return
    following = last + timedelta(days=1)
    others = [item for item in cards if item.provider == card.provider and item is not card]
    for name in sorted(_names(card)):
        same = [item for item in others if name in _names(item)]
        if any(item.active(max(following, at)) for item in same):
            continue  # a past gap is history; what matters is that there is a price now
        if last < at and any(item.effective_from > card.effective_from for item in same):
            continue  # the newest card for the name reports it
        yield Problem("ends", card.id, f"{name} has no price after {last}")


def _card_problems(card: RateCard, cards: list[RateCard], at: date) -> list[Problem]:
    problems: list[Problem] = []
    if card.verified_at is not None and card.verified_at > at:
        problems.append(Problem("future", card.id, f"verified_at is {card.verified_at}"))
    dates = _dates(card, problems)
    retired = min((dates[name] for name in RETIRED if name in dates), default=None)
    if retired is None:
        problems.extend(_ends(card, cards, at))
    if (retired is not None and retired < at) or not card.active(at) or not card.rates:
        return problems
    for name in PROMISES:
        promised = dates.get(name)
        if promised is None or promised > at + LOOK_AHEAD:
            continue
        if card.effective_until is None or card.effective_until > promised:
            problems.append(Problem("promise", card.id, f"{name} is {promised}"))
    if card.verified_at is None or at - card.verified_at > MAX_AGE:
        problems.append(Problem("unchecked", card.id, f"last read {card.verified_at or 'never'}"))
    return problems


def default_models(package: Path, providers: set[str]) -> set[tuple[str, str]]:
    """Every ``(provider, model)`` an adapter or media call uses when none is named."""
    found: set[tuple[str, str]] = set()
    for path in sorted(package.rglob("*.py")):
        for unit in ast.parse(path.read_text(encoding="utf-8")).body:
            strings = {
                node.value
                for node in ast.walk(unit)
                if isinstance(node, ast.Constant) and isinstance(node.value, str)
            }
            models = {value for node in ast.walk(unit) for value in _defaults(node)}
            used = strings & providers or {path.stem.partition("_")[0]} & providers
            found |= {(provider, model) for provider in used for model in models}
    return found


def _defaults(node: ast.AST) -> Iterable[str]:
    pairs: list[tuple[str, ast.AST | None]] = []
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        args = node.args
        positional = [*args.posonlyargs, *args.args]
        tail = positional[len(positional) - len(args.defaults) :]
        pairs += [(arg.arg, value) for arg, value in zip(tail, args.defaults, strict=True)]
        pairs += [(a.arg, v) for a, v in zip(args.kwonlyargs, args.kw_defaults, strict=True)]
    elif isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple):
                names = [getattr(item, "id", "") for item in target.elts]
                pairs += list(zip(names, node.value.elts, strict=False))
            elif isinstance(target, ast.Name):
                pairs.append((target.id, node.value))
    for name, value in pairs:
        if name in ("model", "default_model") and isinstance(value, ast.Constant):
            if isinstance(value.value, str) and value.value:
                yield value.value


def _default_problems(
    cards: list[RateCard], defaults: Iterable[tuple[str, str]], at: date
) -> Iterable[Problem]:
    for provider, model in sorted(defaults):
        for card in cards:
            if not (card.matches(provider, model) and card.active(at)):
                continue
            last = _dates(card, []).get("shutdown_date")
            if last is not None and last <= at + LOOK_AHEAD:
                yield Problem("default", card.id, f"{model} is a default and shuts down {last}")


def _apply(
    problems: list[Problem], exceptions: list[dict[str, Any]], at: date
) -> Iterable[Problem]:
    accepted: set[tuple[str, str]] = set()
    for item in exceptions:
        key = (str(item.get("kind")), str(item.get("card")))
        try:
            until = date.fromisoformat(item["until"])
        except (KeyError, TypeError, ValueError):
            yield Problem("exception", key[1], "needs a last day in `until`")
            continue
        if not str(item.get("reason") or "").strip():
            yield Problem("exception", key[1], "needs a reason")
        elif until >= at:
            accepted.add(key)
        elif any((problem.kind, problem.card) == key for problem in problems):
            yield Problem("exception", key[1], f"the exception for `{key[0]}` ended {until}")
    for problem in problems:
        if (problem.kind, problem.card) not in accepted:
            yield problem


def check(
    data: dict[str, Any],
    at: date,
    *,
    exceptions: Iterable[dict[str, Any]] = (),
    defaults: Iterable[tuple[str, str]] | None = None,
) -> list[Problem]:
    """Every finding for the catalog *data* on the day *at* that no exception covers."""
    cards = [RateCard.from_dict(item) for item in data["cards"]]
    problems: list[Problem] = []
    for field in ("generated_at", "verified_at"):
        value = str(data.get(field) or "")[:10]
        try:
            if date.fromisoformat(value) > at:
                problems.append(Problem("future", "catalog", f"{field} is {data[field]}"))
        except ValueError:
            problems.append(Problem("date", "catalog", f"{field} is {data.get(field)!r}"))
    for card in cards:
        problems.extend(_card_problems(card, cards, at))
    if defaults is None:
        defaults = default_models(ROOT / "opentine" / "models", {card.provider for card in cards})
    problems.extend(_default_problems(cards, defaults, at))
    return list(_apply(problems, list(exceptions), at))


def load_exceptions(path: Path = EXCEPTIONS) -> list[dict[str, Any]]:
    listed = json.loads(path.read_text(encoding="utf-8"))["exceptions"]
    if not isinstance(listed, list) or not all(isinstance(item, dict) for item in listed):
        raise ValueError(f"{path.name}: `exceptions` must be a list of objects")
    return listed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("catalog", nargs="?", type=Path, default=BUNDLED_CATALOG)
    parser.add_argument("--at", type=date.fromisoformat, help="default: today (UTC)")
    parser.add_argument("--exceptions", type=Path, default=EXCEPTIONS)
    args = parser.parse_args(argv)
    at = args.at or datetime.now(UTC).date()
    data = json.loads(args.catalog.read_text(encoding="utf-8"))
    problems = check(data, at, exceptions=load_exceptions(args.exceptions))
    for problem in problems:
        print(problem)
    print(f"{args.catalog.name}: {len(data['cards'])} cards on {at}, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
