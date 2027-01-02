"""Read the public price pages and price files that ``scripts/compare_prices.py`` checks.

Every parser takes the text of one source and returns :class:`Quote` rows: the price a
provider publishes for one model, service tier and context size, with the line it came
from. ``scripts/compare_prices.py`` treats an empty list as an unreadable source: a page
whose layout changed must read as "could not read it", never as "no differences".
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal


@dataclass(frozen=True)
class Quote:
    provider: str
    model: str
    tier: str | None  #: the service tier as opentine bills it, None for the standard price
    long: bool  #: the price above the model's long-context threshold
    dimension: str
    rate: Decimal  #: USD per million tokens
    text: str


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    parse: Callable[[str, date], list[Quote]]


_MONEY = re.compile(r"\$\s*([0-9]+(?:\.[0-9]+)?)")


def _money(text: str) -> Decimal | None:
    found = _MONEY.search(text)
    return Decimal(found[1]) if found else None


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


_OPENAI_DIMENSIONS = {
    "input": "input",
    "output": "output",
    "cached input": "cache_read",
    "30m write": "cache_write_5m",
    "12h write": "cache_write_1h",
}
_OPENAI_TIERS = {"standard", "fast", "ultrafast", "batch", "flex"}


_MODALITIES = {"text": "", "audio": "_audio", "image": "_image"}


def openai(text: str, on: date) -> list[Quote]:
    """OpenAI's pricing page: the tables per speed, per speciality and per modality."""
    quotes: list[Quote] = []
    tier, last, header = None, "standard", None
    for line in text.splitlines():
        last = line.strip().lower() if line.strip().lower() in _OPENAI_TIERS else last
        if line.startswith("#"):
            # A grouped table names its speed on the last line above it that is one.
            heading = re.match(r"#{3,4} (\w+)(?: Pricing Table)?(?: (?:pricing )?data)?\s*$", line)
            title = heading[1].lower() if heading else None
            tier, header = (last if title == "grouped" else title), None
            last = last if heading else "standard"
        if tier not in _OPENAI_TIERS or not line.startswith("|"):
            continue
        row = [name.lower() for name in _cells(line)]
        if header is None:
            header = row
        elif "model" in header and not row[0].startswith("-"):
            cells = dict(zip(header, _cells(line), strict=False))
            for name, cell in cells.items():
                dimension = _OPENAI_DIMENSIONS.get(re.sub(r"^(short|long) context ", "", name))
                kind = _MODALITIES.get(cells.get("modality", "text").lower())
                rate = _money(cell)
                if dimension is None or kind is None or rate is None or " / " in cell:
                    continue
                quotes.append(
                    Quote("openai", cells["model"].split(" ")[0],
                          None if tier == "standard" else tier,
                          name.startswith("long") or "(long context)" in cells["model"],
                          dimension + kind, rate, line.strip())
                )  # fmt: skip
    return quotes


_ANTHROPIC_DIMENSIONS = {
    "base input tokens": "input",
    "5m cache writes": "cache_write_5m",
    "1h cache writes": "cache_write_1h",
    "cache hits and refreshes": "cache_read",
    "output tokens": "output",
    "batch input": "input",
    "batch output": "output",
    "input": "input",
    "output": "output",
}


def anthropic(text: str, on: date) -> list[Quote]:
    """The model, fast mode and batch tables of Anthropic's pricing page."""
    quotes: list[Quote] = []
    tier, header = None, None
    for line in text.splitlines():
        if line.startswith("#"):
            title = line.lstrip("# ").lower()
            tier = "fast" if "fast" in title else "batch" if "batch" in title else None
        if not line.startswith("|"):
            header = None
            continue
        row = _cells(line)
        if header is None:
            header = [name.lower() for name in row]
            continue
        named = re.match(r"Claude (\w+) (\d+(?:\.\d+)?)\b(.*)", row[0])
        if header[0] != "model" or named is None:
            continue
        model = f"claude-{named[1].lower()}-{named[2].replace('.', '-')}"
        for name, cell in zip(header[1:], row[1:], strict=False):
            dimension, rate = _ANTHROPIC_DIMENSIONS.get(name), _money(cell)
            if dimension and rate is not None:
                over = "prompts over" in named[3]
                quotes.append(Quote("anthropic", model, tier, over, dimension, rate, line.strip()))
    return quotes


_GOOGLE_ROWS = {"input price": "input", "output price": "output", "context caching": "cache_read"}


def _google_rate(cell: str, on: date) -> Decimal | None:
    """The price in force on *on*: a cell can hold a later one, 'starting January 1, 2027'."""
    parts = re.split(r"(?=\$)", cell)
    rate = None
    for part in parts:
        starts = re.search(r"starting ([A-Z][a-z]+ \d+, \d{4})", part)
        if "per hour" in part or "per 10s" in part or _money(part) is None:
            continue
        if starts:
            if datetime.strptime(starts[1], "%B %d, %Y").date() <= on:
                rate = _money(part)
        elif rate is None:
            rate = _money(part)
    return rate


def google(text: str, on: date) -> list[Quote]:
    """The per-tier tables of the Gemini API pricing page (the first price of each cell)."""
    quotes: list[Quote] = []
    tiers = r"(?m)^(?=(?:Standard|Batch|Flex|Priority|Contributor)\s*$)"
    for section in re.split(r"(?m)^## ", text)[1:]:
        names = re.search(r"(?s)\n\*(\[`.+?)\*\n", section)
        models = re.findall(r"`([\w.-]+)`", names[1]) if names else []
        for part in re.split(tiers, section)[1:]:
            title, _, body = part.partition("\n")
            tier = title.strip().lower()
            if tier == "contributor":  # an invite-only discount, not a service tier
                continue
            for row in re.findall(r"(?s)<tr>(.*?)</tr>", body):
                cells = [
                    html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", cell))).strip()
                    for cell in re.findall(r"(?s)<t[hd][^>]*>(.*?)</t[hd]>", row)
                ]
                label = cells[0].lower() if cells else ""
                dimension = next((d for k, d in _GOOGLE_ROWS.items() if label.startswith(k)), None)
                rate = _google_rate(cells[-1], on) if dimension else None
                if dimension is None or rate is None or "image" in label or "audio" in label:
                    continue
                if "(audio)" in cells[-1].split("$")[1]:
                    dimension = {"input": "input_audio", "output": "output_audio"}[dimension]
                quotes += [
                    Quote("google", model, None if tier == "standard" else tier, False,
                          dimension, rate, " | ".join(cells))
                    for model in models
                ]  # fmt: skip
    return quotes


_AWS_DIMENSIONS = {
    "input_tokens": "input",
    "output_tokens": "output",
    "cache_read_tokens": "cache_read",
    "cache_write_tokens": "cache_write_5m",
    "cache_write_tokens_1h": "cache_write_1h",
}


def aws(text: str, on: date) -> list[Quote]:
    """Claude on Bedrock (us-east-1) from the AWS price file: global and regional."""
    data = json.loads(text, parse_float=Decimal)
    terms = data["terms"]["OnDemand"]
    quotes: list[Quote] = []
    for sku, product in data["products"].items():
        fields = product["attributes"]
        name = str(fields.get("servicename", "")).removesuffix(" (Amazon Bedrock Edition)")
        usage = str(fields.get("usagetype", "")).removesuffix("-Units").rpartition("USE1_")[2]
        found = re.fullmatch(r"(\w+?)(_global)?_standard", usage)
        dimension = _AWS_DIMENSIONS.get(found[1]) if found else None
        if not name.startswith("Claude ") or dimension is None or found is None:
            continue
        model = name.lower().replace(" ", "-").replace(".", "-")
        for term in terms.get(sku, {}).values():
            for price in term["priceDimensions"].values():
                quotes.append(
                    Quote("bedrock", model, None if found[2] else "regional", False, dimension,
                          Decimal(price["pricePerUnit"]["USD"]), price.get("description", usage))
                )  # fmt: skip
    return quotes


_AZURE_METER = re.compile(
    r"6(?:\.?(\d))?[- ]?(astra|sol|terra|luna) (Short|Long|Sh|Lo)Co "
    r"(Cd Inp|Cd Wr 12hr|Cd Wr|Inp|Opt) (?:Std )?(Gl|DZ) 1M Tokens",
    re.IGNORECASE,
)
_AZURE_DIMENSIONS = {
    "inp": "input",
    "opt": "output",
    "cd inp": "cache_read",
    "cd wr": "cache_write_5m",
    "cd wr 12hr": "cache_write_1h",
}


def azure(text: str, on: date) -> list[Quote]:
    """GPT-6 in Foundry from the Azure retail price API: global and US data zone."""
    quotes: list[Quote] = []
    data = json.loads(text, parse_float=Decimal)
    if data.get("NextPageLink"):
        raise ValueError("the answer has more than one page")
    for item in data["Items"]:
        found = _AZURE_METER.fullmatch(item["meterName"])
        if found is None or item["unitOfMeasure"] != "1M":
            continue
        version = f"6.{found[1]}" if found[1] else "6"
        quotes.append(
            Quote("foundry", f"gpt-{version}-{found[2].lower()}",
                  "us" if found[5].lower() == "dz" else None, found[3].lower().startswith("lo"),
                  _AZURE_DIMENSIONS[found[4].lower()], Decimal(str(item["retailPrice"])),
                  f"{item['meterName']}: {item['retailPrice']}")
        )  # fmt: skip
    return quotes


_AZURE_FILTER = (
    "contains(productName,'GPT6')%20and%20serviceName%20eq%20'Foundry%20Models'"
    "%20and%20armRegionName%20eq%20'eastus2'"
)
SOURCES = (
    Source("openai", "https://developers.openai.com/api/docs/pricing.md", openai),
    Source("anthropic", "https://platform.claude.com/docs/en/about-claude/pricing.md", anthropic),
    Source("google", "https://aistudio.google.com/docs/pricing.md", google),
    Source(
        "aws",
        "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/"
        "AmazonBedrockFoundationModels/current/us-east-1/index.json",
        aws,
    ),
    Source("azure", f"https://prices.azure.com/api/retail/prices?$filter={_AZURE_FILTER}", azure),
)

#: A community list, used only to point at cards worth a look. It is never a price source.
HINTS_URL = (
    "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json"
)
_HINT_FIELDS = {"input_cost_per_token": "input", "output_cost_per_token": "output"}
_HINT_PREFIX = {"google": "gemini/", "groq": "groq/", "mistral": "mistral/", "xai": "xai/",
                "together": "together_ai/", "openai": "", "anthropic": ""}  # fmt: skip


def hints(text: str) -> list[Quote]:
    """Input and output prices from the community list, by opentine provider."""
    data = json.loads(text, parse_float=Decimal, parse_int=Decimal)
    quotes: list[Quote] = []
    for name, entry in data.items():
        for provider, prefix in _HINT_PREFIX.items():
            if not isinstance(entry, dict) or not name.startswith(prefix):
                continue
            if not prefix and entry.get("litellm_provider") != provider:
                continue
            for field, dimension in _HINT_FIELDS.items():
                if isinstance(entry.get(field), Decimal):
                    rate = entry[field] * 1_000_000
                    quotes.append(
                        Quote(provider, name.removeprefix(prefix), None, False, dimension, rate,
                              f"{field} {entry[field]}")
                    )  # fmt: skip
    return quotes


__all__ = ["HINTS_URL", "SOURCES", "Quote", "Source", "hints"]
