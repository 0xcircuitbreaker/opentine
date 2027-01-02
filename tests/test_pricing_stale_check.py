"""The offline check for price cards about to go stale, and the signing script it guards."""

from __future__ import annotations

import json
from datetime import date

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine.billing import PricingCatalog, RateCard, bill
from opentine.billing._catalog_verify import TRUSTED_KEYS
from scripts import check_pricing_catalog, sign_pricing_catalog
from scripts.check_pricing_catalog import check

AT = date(2026, 6, 1)


def _card(model: str = "m", **fields):
    start = fields.pop("effective_from", "2026-01-01")
    return {
        "id": f"p:{model}:{start}",
        "provider": "p",
        "model": model,
        "effective_from": start,
        "rates": {"input": "1", "output": "2"},
        "verified_at": "2026-05-30",
        **fields,
    }


def _catalog(*cards, when: str = "2026-05-31"):
    return {
        "schema": "opentine-pricing/3",
        "catalog_id": "sha256:0",
        "generated_at": f"{when}T00:00:00Z",
        "verified_at": when,
        "cards": list(cards),
        "signature": {"algorithm": "none", "key_id": "none", "value": "none"},
    }


def _found(*cards, exceptions=(), defaults=(), when="2026-05-31", at=AT):
    found = check(_catalog(*cards, when=when), at, exceptions=exceptions, defaults=defaults)
    return [(problem.kind, problem.card) for problem in found]


def test_a_clean_catalog_has_no_findings():
    assert _found(_card(), defaults=[("p", "m")]) == []


def test_a_card_that_ends_in_ten_days_with_no_successor_is_reported():
    card = _card(effective_until="2026-06-11")
    assert _found(card) == [("ends", card["id"])]
    assert _found(card, at=date(2026, 9, 1), when="2026-08-31")  # and still once it has ended
    assert _found(_card(effective_until="2026-09-01")) == []  # further away than 45 days
    assert _found(card, _card(effective_from="2026-06-12")) == []
    assert _found(card, _card(effective_from="2026-06-13")) == [("ends", card["id"])]  # a gap
    assert _found({**card, "metadata": {"shutdown_date": "2026-06-11"}}) == []
    assert _found({**card, "metadata": {"closed_reason": "model-retired"}}) == []


def test_an_alias_the_next_card_forgets_is_reported():
    old = _card(effective_until="2026-06-11", aliases=["short"])
    assert _found(old, _card(effective_from="2026-06-12")) == [("ends", old["id"])]


@pytest.mark.parametrize("field", ["guaranteed_through", "review_by"])
@pytest.mark.parametrize("day", ["2026-05-01", "2026-06-20"])
def test_a_promise_that_is_past_or_near_is_reported(field, day):
    card = _card(metadata={field: day})
    assert _found(card) == [("promise", card["id"])]
    assert _found(_card(metadata={field: "2026-12-01"})) == []


def test_a_default_model_about_to_shut_down_is_reported():
    card = _card(metadata={"shutdown_date": "2026-06-20"})
    assert _found(card, defaults=[("p", "m")]) == [("default", card["id"])]
    assert _found(card) == []


def test_a_price_nobody_read_for_sixty_days_is_reported():
    card = _card(verified_at="2026-04-01")
    assert _found(card) == [("unchecked", card["id"])]
    assert _found({**card, "metadata": {"shutdown_date": "2026-05-01"}}) == []


def test_dates_in_the_future_and_dates_that_are_none_are_reported():
    assert _found(_card(), when="2026-06-02") == [("future", "catalog")] * 2
    card = _card(verified_at="2026-06-02")
    assert _found(card) == [("future", card["id"])]
    assert _found(_card(metadata={"review_by": "soon"}))[0][0] == "date"


def test_an_exception_needs_a_reason_and_expires():
    card = _card(effective_until="2026-06-11")
    accepted = {"kind": "ends", "card": card["id"], "reason": "known", "until": "2026-06-05"}
    assert _found(card, exceptions=[accepted]) == []
    assert ("ends", card["id"]) in _found(card, exceptions=[{**accepted, "reason": " "}])
    assert ("ends", card["id"]) in _found(card, exceptions=[{**accepted, "until": None}])
    late = _found(card, exceptions=[accepted], at=date(2026, 6, 6))
    assert sorted(late) == [("ends", card["id"]), ("exception", card["id"])]


def test_the_default_models_are_read_from_the_adapters():
    providers = {"openai", "anthropic", "google", "kimi", "fireworks"}
    package = check_pricing_catalog.ROOT / "opentine" / "models"
    found = check_pricing_catalog.default_models(package, providers)
    assert {provider for provider, _ in found} == providers
    assert ("openai", "gpt-image-2") in found  # a media default, not only chat models


def test_the_command_exits_one_and_names_the_card(tmp_path, capsys):
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(_catalog(_card(effective_until="2026-06-11"))), encoding="utf-8")
    assert check_pricing_catalog.main([str(path), "--at", "2026-06-01"]) == 1
    assert "ends: p:m:2026-01-01: m has no price after 2026-06-11" in capsys.readouterr().out
    path.write_text(json.dumps(_catalog(_card())), encoding="utf-8")
    assert check_pricing_catalog.main([str(path), "--at", "2026-06-01"]) == 0


def test_the_signing_script_refuses_a_failing_catalog(tmp_path, monkeypatch, capsys):
    key = Ed25519PrivateKey.generate()
    pem = tmp_path / "key.pem"
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    path = tmp_path / "catalog.json"
    args = [str(path), "--key", str(pem), "--key-id", "throwaway", "--at", "2026-06-01"]

    path.write_text(json.dumps(_catalog(_card(effective_until="2026-06-11")), indent=2) + "\n")
    before = path.read_bytes()
    assert sign_pricing_catalog.main(args) == 1
    assert path.read_bytes() == before
    assert "not signed: 1 problem(s)" in capsys.readouterr().err

    path.write_text(json.dumps(_catalog(_card()), indent=2) + "\n")
    assert sign_pricing_catalog.main(args) == 0
    public = capsys.readouterr().out.rsplit("public_key=")[1].strip()
    monkeypatch.setitem(TRUSTED_KEYS, "throwaway", public)
    assert PricingCatalog.load(path).signed


def _bill(at: str, **fields):
    card = RateCard.from_dict(_card(metadata={"guaranteed_through": "2026-06-30"}, **fields))
    catalog = PricingCatalog("sha256:0", (card,), "0")
    return bill("p", "m", {"input": 1_000_000}, effective_at=at, catalog=catalog)


def test_a_run_after_the_promised_date_is_priced_with_a_warning():
    kept, late = _bill("2026-06-30"), _bill("2026-07-01")
    assert kept.warnings == ()
    assert (late.status, late.amount_usd) == (kept.status, kept.amount_usd)
    assert "promised this price until 2026-06-30" in late.warnings[0]
    assert _bill("2026-07-01", verified_at="2026-07-01").warnings == ()  # read again since
