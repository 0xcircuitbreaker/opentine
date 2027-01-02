"""Implementation of the explicit ``tine pricing`` lifecycle commands.

Every subcommand takes ``--json`` and emits the object documented in
:mod:`opentine.commands.json_pricing`; the rich rendering below stays the default.
"""

from __future__ import annotations

import argparse
import time
from collections.abc import Mapping
from pathlib import Path

import httpx
from rich.console import Console
from rich.table import Table

from opentine.billing import BUNDLED_CATALOG, PricingCatalog, install_catalog, load_catalogs
from opentine.billing._catalog_file import read_regular
from opentine.billing._catalog_install import installed_catalog_path
from opentine.billing._price_notes import ended_note, ended_on
from opentine.billing.catalog import MAX_CATALOG_BYTES, CatalogError
from opentine.billing.types import as_date
from opentine.commands.common import _terminal
from opentine.commands.errors import fail
from opentine.commands.json_pricing import emit_check, emit_list, emit_show, emit_update

#: The one place a new signed catalog is published between releases. It is fetched only
#: when somebody runs ``tine pricing update``, and only a trusted signature installs it.
CATALOG_URL = (
    "https://raw.githubusercontent.com/0xcircuitbreaker/opentine/main/"
    "opentine/data/pricing_catalog.json"
)


def add_pricing_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("pricing", help="Inspect and update signed pricing catalogs")
    actions = parser.add_subparsers(dest="pricing_command", required=True)

    listing = actions.add_parser("list", help="List effective rate cards")
    listing.add_argument("--provider", help="Only this provider's rates")
    listing.add_argument("--model", help="Only this model's rates")
    listing.add_argument("--at", help="Effective date (YYYY-MM-DD)")

    show = actions.add_parser("show", help="Show the selected exact rate card")
    show.add_argument("provider", help="The provider")
    show.add_argument("model", help="The model id")
    show.add_argument("--at", help="Effective date (YYYY-MM-DD)")

    check = actions.add_parser("check", help="Verify catalog hash and signature")
    check.add_argument("path", nargs="?", default=str(BUNDLED_CATALOG),
                       help="The catalog file to check (default: the bundled one)")  # fmt: skip
    check.add_argument("--allow-unsigned", action="store_true",
                       help="Accept a catalog without a signature")  # fmt: skip

    update = actions.add_parser("update", help="Install the newest signed catalog")
    update.add_argument("source", nargs="?", default=CATALOG_URL,
        help="HTTPS URL or local JSON file (default: the project's published catalog)")  # fmt: skip
    # Must match where load_catalogs() actually reads the installed catalog from, or the
    # install silently has no effect under a non-default XDG_CONFIG_HOME.
    update.add_argument("--dest", default=str(installed_catalog_path()),
        help="Where to install the catalog (default: beside your own pricing.json)")  # fmt: skip

    # One flag, one spelling, on every pricing subcommand: a catalog is exactly the
    # kind of thing CI diffs, so none of the four may be human-only.
    for action in (listing, show, check, update):
        action.add_argument("--json", action="store_true", help="Emit one JSON object on stdout")


def _selected(args: argparse.Namespace, card) -> bool:
    """Whether ``list``'s filters keep this card — one predicate for both renderings."""
    if args.provider and card.provider.casefold() != args.provider.casefold():
        return False
    if args.model and args.model.casefold() not in card.model.casefold():
        return False
    return not (args.at and not card.active(card.effective_from.fromisoformat(args.at)))


def _cmd_list(args: argparse.Namespace, console: Console) -> None:
    catalog = load_catalogs()
    ordered = sorted(
        catalog.cards, key=lambda card: (card.provider, card.model, card.effective_from)
    )
    cards = [card for card in ordered if _selected(args, card)]
    if args.json:
        emit_list(catalog, cards)
        return
    table = Table(title=f"Pricing catalog {catalog.id[:19]}…")
    for column in ("Provider", "Model", "Effective", "Input", "Cache", "Output", "Checked", "Card"):
        table.add_column(column)
    for card in cards:
        table.add_row(
            _terminal(card.provider),
            _terminal(card.model),
            card.effective_from.isoformat(),
            str(card.rates.get("input", "?")),
            str(card.rates.get("cache_read", "-")),
            str(card.rates.get("output", "?")),
            str(card.verified_at or "-"),
            _terminal(card.id),
        )
    console.print(table)


def _pairs(values: Mapping[str, object], join: str) -> str:
    return ", ".join(f"{name}{join}{value}" for name, value in values.items())


def _cmd_show(args: argparse.Namespace, console: Console) -> None:
    catalog = load_catalogs()
    card = catalog.lookup(args.provider, args.model, effective_at=args.at)
    if card is None:
        last = ended_on(catalog, args.provider, args.model, as_date(args.at))
        if last is not None:
            raise SystemExit(f"{args.provider}/{args.model}: {ended_note(last)}")
        raise SystemExit(f"No exact rate card for {args.provider}/{args.model}")
    if args.json:
        emit_show(catalog, card)
        return
    data = card.to_dict()
    console.print(
        f"[bold]{_terminal(card.provider)}/{_terminal(card.model)}[/]  {_terminal(card.id)}"
    )
    console.print(f"effective: {card.effective_from} through {card.effective_until or 'open'}")
    console.print(
        f"rates / MTok ({_terminal(card.currency)}): {_terminal(_pairs(data['rates'], ' '))}"
    )
    if card.context_thresholds:
        rules = (
            f"over {rule['input_tokens']} input tokens: {_pairs(rule.get('multipliers', {}), ' x')}"
            for rule in card.context_thresholds
        )
        console.print(f"context rules: {_terminal('; '.join(rules))}")
    console.print(f"last checked: {card.verified_at or '-'}")
    for source in card.source_urls:
        console.print(f"source: {_terminal(source)}")


def _cmd_check(args: argparse.Namespace, console: Console) -> None:
    catalog = PricingCatalog.load(args.path, require_signature=not args.allow_unsigned)
    state = "signed" if catalog.signed else "unsigned local overlay"
    if args.json:
        emit_check(catalog, args.path, state)
        return
    console.print(
        f"[green]OK[/] {_terminal(args.path)} {_terminal(catalog.id)} "
        f"({state}, {len(catalog.cards)} cards)"
    )


def _cmd_update(args: argparse.Namespace, console: Console) -> None:
    if args.source.startswith("http://"):
        raise ValueError("remote catalog updates require HTTPS")
    if args.source.startswith("https://"):
        with httpx.stream("GET", args.source, timeout=30, follow_redirects=False) as response:
            response.raise_for_status()
            if response.is_redirect:
                raise ValueError("catalog update redirects are not followed")
            declared = int(response.headers.get("content-length", "0"))
            if declared > MAX_CATALOG_BYTES:
                raise ValueError("pricing catalog exceeds maximum size")
            downloaded = bytearray()
            started = time.monotonic()
            for chunk in response.iter_bytes():
                if time.monotonic() - started > 30:
                    raise ValueError("pricing catalog download exceeded total deadline")
                downloaded.extend(chunk)
                if len(downloaded) > MAX_CATALOG_BYTES:
                    raise ValueError("pricing catalog exceeds maximum size")
            raw = bytes(downloaded)
    else:
        raw = read_regular(Path(args.source), MAX_CATALOG_BYTES)  # never a pipe or device
    catalog = install_catalog(raw, args.dest)
    if args.json:
        emit_update(catalog, args.source, args.dest)
        return
    console.print(f"[green]Installed[/] {_terminal(catalog.id)} -> {_terminal(args.dest)}")


def cmd_pricing(args: argparse.Namespace, console: Console) -> None:
    commands = {
        "list": _cmd_list,
        "show": _cmd_show,
        "check": _cmd_check,
        "update": _cmd_update,
    }
    try:
        commands[args.pricing_command](args, console)
    except (CatalogError, OSError, httpx.HTTPError, ValueError) as exc:
        fail(f"Pricing error: {exc}", cause=exc)
