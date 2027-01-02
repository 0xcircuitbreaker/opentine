"""Compare the bundled price cards with what the providers publish today.

    python -m scripts.compare_prices [--catalog FILE] [--at YYYY-MM-DD] [--saved DIR]

Reads the public price pages and price files in ``scripts/pricing_sources.py``, prints
every price that differs from our card (ours, theirs, the line it came from and the
link) and exits 1. A source that cannot be fetched, or read, is a failure too: silence
must never mean "nobody looked". Prices we report as unknown and the community list are
printed for information only.

It only reads and reports. It holds no key and changes no card: a person checks the
provider's page and signs the next catalog.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Iterable
from datetime import UTC, date, datetime
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from opentine.billing import BUNDLED_CATALOG, PricingCatalog, Usage, bill  # noqa: E402
from scripts.pricing_sources import HINTS_URL, SOURCES, Quote, Source, hints  # noqa: E402

MAX_SOURCE_BYTES = 64 * 1024 * 1024
Fetch = Callable[[str, str], str]


def fetch(name: str, url: str) -> str:
    """One public page, over HTTPS, with a size limit and no credentials."""
    with httpx.stream("GET", url, timeout=60, follow_redirects=True) as response:
        response.raise_for_status()
        body = bytearray()
        for chunk in response.iter_bytes():
            body.extend(chunk)
            if len(body) > MAX_SOURCE_BYTES:
                raise ValueError("source exceeds the size limit")
    return body.decode("utf-8")


def ours(catalog: PricingCatalog, quote: Quote, at: date) -> Decimal | str | None:
    """Our rate for *quote*, ``None`` without a card, or why the card gives none."""
    card = catalog.lookup(quote.provider, quote.model, effective_at=at)
    if card is None:
        return None
    thresholds = [int(rule["input_tokens"]) for rule in card.context_thresholds]
    if quote.long and not thresholds:
        return "no long-context price"
    count = 1_000
    usage = {quote.dimension: count}
    if quote.long:  # cross the threshold with the smallest dimension that counts as input
        other = "input" if quote.dimension != "input" else "cache_read"
        usage[other] = max(thresholds) + 1
    result = bill(
        quote.provider,
        quote.model,
        Usage.from_dict(usage),
        effective_at=at,
        service_tier=quote.tier,
        catalog=catalog,
    )
    amount = result.calculation.get("components_usd", {}).get(quote.dimension)
    if amount is None:
        return f"no {quote.tier or 'standard'} {quote.dimension} price"
    return Decimal(amount) * 1_000_000 / count


def same(rate: Decimal, quote: Decimal) -> bool:
    """Equal, or equal once rounded to the digits the page prints ($0.125 as $0.13)."""
    exponent = quote.as_tuple().exponent
    rounded = rate.quantize(Decimal(1).scaleb(int(exponent)), ROUND_HALF_UP)
    return rate == quote or (rounded == quote and abs(rate - quote) * 20 < quote)


def compare(
    catalog: PricingCatalog, source: Source, quotes: Iterable[Quote], at: date
) -> tuple[list[dict[str, Any]], list[str]]:
    """The prices that differ, and what the source prices that we report as unknown."""
    found: list[dict[str, Any]] = []
    unpriced: set[str] = set()
    for quote in quotes:
        rate = ours(catalog, quote, at)
        if rate is None:
            unpriced.add(f"{quote.provider}/{quote.model}")
        elif isinstance(rate, str):  # unknown to us, so never a wrong amount
            unpriced.add(f"{quote.provider}/{quote.model} ({rate})")
        elif not same(rate, quote.rate):
            found.append(
                {
                    "card": f"{quote.provider}/{quote.model}",
                    "price": " ".join(
                        filter(None, (quote.tier, "long" if quote.long else "", quote.dimension))
                    ),
                    "ours": str(rate),
                    "theirs": str(quote.rate),
                    "quote": quote.text,
                    "link": source.url,
                }
            )
    return found, sorted(unpriced)


def run(catalog: PricingCatalog, at: date, read: Fetch, out: Callable[[str], None]) -> int:
    """Check every source; the exit status is 1 when any price differs or cannot be read."""
    failed = False
    for source in SOURCES:
        try:
            quotes = source.parse(read(source.name, source.url), at)
            if not quotes:
                raise ValueError("no prices found; its layout may have changed")
        except (httpx.HTTPError, OSError, ValueError, KeyError, TypeError, ArithmeticError) as exc:
            failed = True
            out(f"COULD NOT READ {source.name}: {exc}\n  {source.url}")
            continue
        found, unpriced = compare(catalog, source, quotes, at)
        failed = failed or bool(found)
        out(f"{source.name}: {len(quotes)} prices read, {len(found)} differ")
        for item in found:
            out(
                f"  DIFFERS {item['card']} {item['price']}: ours {item['ours']}, "
                f"theirs {item['theirs']}\n    {item['quote'][:300]}\n    {item['link']}"
            )
        if unpriced:
            out(f"  not priced by us: {', '.join(unpriced)}")
    try:
        leads = hints(read("hints", HINTS_URL))
    except (httpx.HTTPError, OSError, ValueError, ArithmeticError) as exc:
        out(f"community list not read (hints only): {exc}")
        return int(failed)
    source = Source("community list", HINTS_URL, lambda text, on: [])
    found, _ = compare(catalog, source, leads, at)
    out(f"community list: {len(found)} price(s) differ; hints only, check the provider's page")
    for item in found:
        out(f"  hint {item['card']} {item['price']}: ours {item['ours']}, theirs {item['theirs']}")
    return int(failed)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--catalog", type=Path, default=BUNDLED_CATALOG)
    parser.add_argument("--allow-unsigned", action="store_true")
    parser.add_argument("--at", type=date.fromisoformat, default=None, help="default: today (UTC)")
    parser.add_argument("--saved", type=Path, help="read DIR/NAME files instead of the network")
    args = parser.parse_args(argv)
    catalog = PricingCatalog.load(args.catalog, require_signature=not args.allow_unsigned)
    saved = args.saved

    def read_saved(name: str, url: str) -> str:
        return (saved / name).read_text(encoding="utf-8")

    at = args.at or datetime.now(UTC).date()
    return run(catalog, at, read_saved if saved else fetch, print)


if __name__ == "__main__":
    raise SystemExit(main())
