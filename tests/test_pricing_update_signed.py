"""``tine pricing update``: a signed catalog in its own file, and what it may change."""

from __future__ import annotations

import base64
import json
import os
from datetime import UTC, date, datetime, timedelta
from pathlib import Path, PureWindowsPath

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import cli, pricing_cli
from opentine.billing import (
    BUNDLED_CATALOG,
    CatalogError,
    Usage,
    _catalog_install,
    _catalog_verify,
    bill,
    catalog,
    install_catalog,
    load_catalogs,
)
from opentine.graph import Run, StepKind

NOW = datetime(2099, 1, 1, tzinfo=UTC)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.delenv("TINE_PRICING_CATALOG", raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config" / "opentine").mkdir(parents=True)
    return tmp_path


@pytest.fixture
def signed(monkeypatch):
    private = Ed25519PrivateKey.generate()
    public = base64.b64encode(private.public_key().public_bytes_raw()).decode()
    monkeypatch.setitem(_catalog_verify.TRUSTED_KEYS, "test-release", public)

    def sign(change=lambda cards: cards, when: datetime = NOW) -> bytes:
        data = json.loads(BUNDLED_CATALOG.read_text(encoding="utf-8"))
        data["generated_at"] = when.isoformat()
        data["cards"] = change(data["cards"])
        body = {k: v for k, v in data.items() if k not in {"catalog_id", "signature"}}
        data["catalog_id"] = "sha256:" + _catalog_verify.catalog_hash(data)
        value = private.sign(_catalog_verify.signed_message(_catalog_verify.SCHEME_V2, body))
        data["signature"] = {
            "algorithm": _catalog_verify.SCHEME_V2,
            "key_id": "test-release",
            "value": base64.b64encode(value).decode(),
        }
        return json.dumps(data).encode()

    return sign


def _own_overlay() -> bytes:
    data = {
        "schema": "opentine-pricing/1",
        "generated_at": "2026-01-01T00:00:00Z",
        "cards": [
            {
                "id": "mine",
                "provider": "openai",
                "model": "gpt-4o",
                "effective_from": "2026-01-01",
                "rates": {"input": "7", "output": "7"},
            }
        ],
    }
    data["catalog_id"] = "sha256:" + _catalog_verify.catalog_hash(data)
    return json.dumps(data, indent=1).encode() + b"\r\n"  # bytes no writer of ours makes


def _without(model: str):
    return lambda cards: [card for card in cards if card["model"] != model]


def _invoke(capsys, *argv: str) -> tuple[int, str]:
    try:
        cli.main(list(argv))
        code = 0
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        if isinstance(exc.code, str):
            print(exc.code)
    captured = capsys.readouterr()
    return code, " ".join((captured.out + captured.err).split())


class _Response:
    is_redirect = False
    headers: dict[str, str] = {}

    def __init__(self, body: bytes):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def raise_for_status(self):
        return None

    def iter_bytes(self):
        yield self.body


def test_update_without_an_argument_fetches_the_published_catalog(home, capsys, monkeypatch):
    asked = []

    def stream(method, url, **options):
        asked.append((method, url, options["follow_redirects"]))
        return _Response(BUNDLED_CATALOG.read_bytes())

    monkeypatch.setattr(pricing_cli.httpx, "stream", stream)
    own = catalog.user_catalog_path()
    own.write_bytes(_own_overlay())
    before = own.read_bytes()

    code, out = _invoke(capsys, "pricing", "update")

    assert code == 0, out
    assert asked == [("GET", pricing_cli.CATALOG_URL, False)]
    assert pricing_cli.CATALOG_URL.startswith("https://raw.githubusercontent.com/")
    assert _catalog_install.installed_catalog_path().is_file()
    assert own.read_bytes() == before
    assert load_catalogs().lookup("openai", "gpt-4o").id == "mine"


def test_a_card_the_new_catalog_withdraws_no_longer_prices(home, signed):
    assert load_catalogs().lookup("kimi", "kimi-k2.6") is not None
    path = _catalog_install.installed_catalog_path()
    install_catalog(signed(_without("kimi-k2.6")), path, now=NOW)
    catalog.user_catalog_path().write_bytes(_own_overlay())
    loaded = load_catalogs()
    assert loaded.lookup("kimi", "kimi-k2.6") is None
    assert loaded.lookup("openai", "gpt-4o").id == "mine"  # the own overlay stays on top


def test_a_signed_file_in_the_old_place_is_still_read(home, signed):
    catalog.user_catalog_path().write_bytes(signed(_without("kimi-k2.6")))
    assert load_catalogs().lookup("kimi", "kimi-k2.6") is None
    newer = signed(when=NOW + timedelta(hours=1))
    install_catalog(newer, _catalog_install.installed_catalog_path(), now=NOW)
    assert load_catalogs().lookup("kimi", "kimi-k2.6") is not None


def test_an_installed_catalog_older_than_a_new_release_is_skipped_quietly(
    home, signed, monkeypatch
):
    path = _catalog_install.installed_catalog_path()
    path.write_bytes(signed(_without("kimi-k2.6"), datetime(2026, 1, 1, tzinfo=UTC)))
    skipped: list[Path] = []
    monkeypatch.setattr(catalog, "stale_catalog_hook", skipped.append)
    assert load_catalogs().lookup("kimi", "kimi-k2.6") is not None
    assert skipped == []


def test_a_catalog_dated_two_days_ahead_is_refused(home, signed):
    path = home / "catalog.json"
    with pytest.raises(CatalogError, match="in the future"):
        install_catalog(signed(when=NOW + timedelta(days=2)), path, now=NOW)
    assert not path.exists()
    install_catalog(signed(when=NOW + timedelta(hours=23)), path, now=NOW)


def test_an_unsigned_catalog_is_never_overwritten(home, signed):
    path = catalog.user_catalog_path()
    path.write_bytes(_own_overlay())
    with pytest.raises(CatalogError, match="your own unsigned catalog"):
        install_catalog(signed(), path, now=NOW)
    assert path.read_bytes() == _own_overlay()


def _edited() -> bytes:
    data = json.loads(_own_overlay())
    data["cards"][0]["rates"]["input"] = "8"  # and the catalog id left as it was
    return json.dumps(data).encode()


@pytest.mark.parametrize("content", [_edited(), b"{not json", b"notes\n", b""])
@pytest.mark.parametrize("name", ["pricing.json", "notes.txt"])
def test_a_file_that_is_no_signed_catalog_is_never_overwritten(home, signed, capsys, name, content):
    source, path = home / "new.json", catalog.user_catalog_path().with_name(name)
    source.write_bytes(signed(when=datetime(2026, 12, 1, tzinfo=UTC)))
    path.write_bytes(content)
    code, out = _invoke(capsys, "pricing", "update", str(source), "--dest", str(path))
    assert code == 1 and "refusing to overwrite" in out
    assert path.read_bytes() == content


def test_a_damaged_installed_catalog_is_named_and_repaired(home, signed, capsys):
    path = _catalog_install.installed_catalog_path()
    path.write_bytes(b"{not json")
    with pytest.raises(CatalogError) as failed:
        load_catalogs()
    assert str(path) in str(failed.value) and "run `tine pricing update`" in str(failed.value)
    source = home / "new.json"
    source.write_bytes(signed(when=datetime(2026, 12, 1, tzinfo=UTC)))
    code, out = _invoke(capsys, "pricing", "update", str(source))
    assert code == 0, out
    assert load_catalogs().lookup("kimi", "kimi-k2.6") is not None


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes unavailable")
def test_a_named_pipe_is_refused_at_once(home, capsys, monkeypatch):
    os.mkfifo(home / "pipe")
    opened = pricing_cli.Path.open

    def checked(self, *args, **options):
        assert self.name != "pipe", "a plain open waits for a writer"
        return opened(self, *args, **options)

    monkeypatch.setattr(pricing_cli.Path, "open", checked)
    code, out = _invoke(capsys, "pricing", "update", str(home / "pipe"))
    assert code == 1 and "not a regular file" in out


def test_an_ended_price_reads_differently_from_an_unknown_model(home, capsys):
    usage = Usage(input=1000, output=10)
    ended = bill("kimi", "kimi-k2.5", usage, effective_at=date(2026, 12, 1))
    never = bill("kimi", "no-such-model", usage, effective_at=date(2026, 12, 1))
    assert ended.status == never.status == "unknown"
    assert ended.amount_usd is None and never.amount_usd is None
    assert ended.warnings == (
        "this price ended on 2026-08-31; run `tine pricing update`; price is unknown",
    )
    assert never.warnings == ("no exact provider/model rate card; price is unknown",)

    code, out = _invoke(capsys, "pricing", "show", "kimi", "kimi-k2.5", "--at", "2026-12-01")
    assert code == 1 and "this price ended on 2026-08-31" in out
    code, out = _invoke(capsys, "pricing", "show", "kimi", "no-such-model")
    assert code == 1 and "No exact rate card" in out


def test_show_list_and_cost_say_when_a_price_was_last_checked(home, capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "300")
    card = load_catalogs().lookup("kimi", "kimi-k2.6")
    day = card.verified_at.isoformat()
    _, shown = _invoke(capsys, "pricing", "show", "kimi", "kimi-k2.6")
    assert f"last checked: {day}" in shown
    _, listed = _invoke(capsys, "pricing", "list", "--provider", "kimi", "--model", "kimi-k2.6")
    assert "Checked" in listed

    run = Run(run_id="r")
    billed = bill("kimi", "kimi-k2.6", Usage(input=1000, output=10), effective_at=card.verified_at)
    run.add_step(
        StepKind.done,
        {"text": "x"},
        model_info="kimi-k2.6",
        usage={"input": 1000, "output": 10},
        cost=float(billed.amount_usd),
        billing=billed.to_dict(),
    )
    run.save(home / "r.tine")
    _, cost = _invoke(capsys, "cost", "r.tine")
    assert f"Prices last checked: {day}" in cost
    _, text = _invoke(capsys, "cost", "r.tine", "--json")
    assert json.loads(text)["prices_checked"] == {card.id: day}


def test_a_windows_path_is_a_file_not_an_address(home, capsys, monkeypatch):
    opened = []

    def read(path, limit):
        opened.append(str(path))
        raise FileNotFoundError(2, "No such file", str(path))

    monkeypatch.setattr(pricing_cli, "Path", PureWindowsPath)
    monkeypatch.setattr(pricing_cli, "read_regular", read)
    monkeypatch.setattr(pricing_cli.httpx, "stream", lambda *a, **k: pytest.fail("fetched"))
    source = r"C:\Users\Ann Lee\pricing.json"
    code, out = _invoke(capsys, "pricing", "update", source, "--dest", str(home / "d.json"))
    assert code == 1 and opened == [source]
    assert "Pricing error" in out


def test_an_install_into_a_folder_with_spaces_replaces_the_file(home, signed):
    path = home / "Ann Lee" / "pricing-signed.json"
    path.parent.mkdir()
    install_catalog(signed(), path, now=NOW)
    newer = signed(when=NOW + timedelta(hours=1))
    install_catalog(newer, path, now=NOW)
    assert json.loads(path.read_bytes()) == json.loads(newer)
    assert [item.name for item in path.parent.iterdir()] == [path.name]  # no temporary file left
