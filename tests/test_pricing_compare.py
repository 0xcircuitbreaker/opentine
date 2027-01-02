"""The price-page comparison, on short excerpts of the pages and files it reads."""

from __future__ import annotations

import json
from datetime import date
from decimal import Decimal

import pytest

from opentine.billing import PricingCatalog, RateCard
from scripts import compare_prices, pricing_sources

AT = date(2027, 1, 2)
OPENAI = """### Standard pricing data
| Model | Short context input | Short context 12h write | Long context output |
| --- | --- | --- | --- |
| gpt-9 (new) | $2.00 | $5.00 | $15.00 |
### Batch pricing data
| Model | Short context input |
| --- | --- |
| gpt-9 | $0.13 |
Fast
### Grouped Pricing Table data
| Category | Model | Input | 30m write |
| --- | --- | --- | --- |
| Law | gpt-9-law (long context) | $32.00 | - |
"""
ANTHROPIC = """## Model pricing
| Model | Base Input Tokens | 5m Cache Writes | Output Tokens |
| --- | --- | --- | --- |
| Claude Opus 9.1 | $4 / MTok | $5 / MTok | $20 / MTok |
### Batch processing
| Model | Batch input | Batch output |
| --- | --- | --- |
| Claude Opus 9.1 | $2 / MTok | $10 / MTok |
"""
GOOGLE = """## Gemini 9
*[`gemini-9`](/docs/models/gemini-9)*
Standard
<table><tr><th>Input price</th><td>Free</td>
<td>$1.00 through December 31, 2026. $1.50 starting January 1, 2027.</td></tr>
<tr><th>Output price</th><td>Free</td><td>$6.00 (text)</td></tr></table>
Contributor
<table><tr><th>Input price</th><td>-</td><td>$0.10</td></tr></table>
"""
AWS = json.dumps(
    {
        "products": {
            "S": {
                "attributes": {
                    "servicename": "Claude Opus 9.1 (Amazon Bedrock Edition)",
                    "usagetype": "USE1-MP:USE1_input_tokens_global_standard-Units",
                }
            }
        },
        "terms": {
            "OnDemand": {"S": {"T": {"priceDimensions": {"P": {"pricePerUnit": {"USD": "4.0"}}}}}}
        },  # noqa: E501
    }
)
AZURE = json.dumps(
    {
        "Items": [
            {
                "meterName": "6.1 sol ShortCo Inp Gl 1M Tokens",
                "unitOfMeasure": "1M",
                "retailPrice": 2.0,
            }
        ]
    }  # noqa: E501
)
HINTS = json.dumps({"gpt-9": {"litellm_provider": "openai", "input_cost_per_token": 0.000001}})
PAGES = dict(openai=OPENAI, anthropic=ANTHROPIC, google=GOOGLE, aws=AWS, azure=AZURE, hints=HINTS)


def _rows(name):
    source = next(item for item in pricing_sources.SOURCES if item.name == name)
    return {
        (q.model, q.tier, q.long, q.dimension): str(q.rate) for q in source.parse(PAGES[name], AT)
    }


def test_each_page_is_read_into_prices():
    assert _rows("openai") == {
        ("gpt-9", None, False, "input"): "2.00",
        ("gpt-9", None, False, "cache_write_1h"): "5.00",
        ("gpt-9", None, True, "output"): "15.00",
        ("gpt-9", "batch", False, "input"): "0.13",
        ("gpt-9-law", "fast", True, "input"): "32.00",
    }
    assert _rows("anthropic") == {
        ("claude-opus-9-1", None, False, "input"): "4",
        ("claude-opus-9-1", None, False, "cache_write_5m"): "5",
        ("claude-opus-9-1", None, False, "output"): "20",
        ("claude-opus-9-1", "batch", False, "input"): "2",
        ("claude-opus-9-1", "batch", False, "output"): "10",
    }
    assert _rows("aws") == {("claude-opus-9-1", None, False, "input"): "4.0"}
    assert _rows("azure") == {("gpt-6.1-sol", None, False, "input"): "2.0"}


def test_a_google_price_that_starts_later_is_used_from_its_day():
    assert _rows("google")["gemini-9", None, False, "input"] == "1.50"
    before = pricing_sources.google(GOOGLE, date(2026, 12, 31))
    assert [str(quote.rate) for quote in before] == ["1.00", "6.00"]  # no contributor price


def _catalog(rate: str):
    card = RateCard(
        "openai:gpt-9",
        "openai",
        "gpt-9",
        {"input": Decimal(rate), "cache_write_1h": Decimal(5), "output": Decimal(10)},
        context_thresholds=({"id": "t", "input_tokens": 1000, "multipliers": {"output": "1.5"}},),
        service_rates={"batch": {"input": Decimal("0.125")}},
    )
    return PricingCatalog("sha256:0", (card,), "0")


def _run(catalog, pages):
    lines: list[str] = []
    status = compare_prices.run(catalog, AT, lambda name, url: pages[name], lines.append)
    return status, "\n".join(lines)


def test_equal_prices_pass_and_hints_do_not_fail():
    status, text = _run(_catalog("2"), PAGES)
    assert status == 0  # $0.125 is printed as $0.13 on the page
    assert "openai: 5 prices read, 0 differ" in text
    assert "hint openai/gpt-9 input: ours 2" in text
    assert "not priced by us: anthropic/claude-opus-9-1" in text


def test_a_price_that_changed_is_reported_with_the_line_and_the_link():
    status, text = _run(_catalog("3"), PAGES)
    assert status == 1
    assert "DIFFERS openai/gpt-9 input: ours 3" in text and "theirs 2.00" in text
    assert "| gpt-9 (new) | $2.00" in text
    assert "https://developers.openai.com/api/docs/pricing.md" in text


@pytest.mark.parametrize("page", ["", "# A new layout\n", None])
def test_a_page_that_cannot_be_read_is_a_failure(page):
    def read(name, url):
        if name != "openai":
            return PAGES[name]
        if page is None:
            raise OSError("no route")
        return page

    lines: list[str] = []
    assert compare_prices.run(_catalog("2"), AT, read, lines.append) == 1
    assert lines[0].startswith("COULD NOT READ openai")
