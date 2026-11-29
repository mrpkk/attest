"""Несобранный продукт: правильное состояние — касса не продаёт и витрина не показывает.

29.11.2026: сторож падал каждый прогон, потому что отсутствие Channel Vault на витрине
считалось поломкой, хотя продукт ещё не собран.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pw", ROOT / "scripts" / "products_watchdog.py")
pw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pw)


def _patch(monkeypatch, cashier_body: str, offer: bool):
    pages = {"https://attest.rta.lat/store": (200, "<html>store</html>")}

    def fake_fetch(url, timeout=15):
        if "nidhipati" in url:
            return 200, cashier_body
        return 200, "<html>ok</html>"

    monkeypatch.setattr(pw, "fetch", fake_fetch)
    monkeypatch.setattr(pw, "OFFER_PAGES", tuple(pages))
    monkeypatch.setattr(pw, "PRODUCTS", {"channel-vault-export": "not_built"})
    monkeypatch.setattr(pw, "CASHIER_MARK", {"channel-vault-export": "vault"})
    monkeypatch.setattr(pw, "offer_surface", lambda slug, pages: (offer, "" if offer else "нет на витрине"))


def test_waitlist_and_absent_from_store_is_ok(monkeypatch):
    _patch(monkeypatch, "<h1>Channel Vault</h1><p>Не продаётся</p>", offer=False)
    res = pw.check_products()
    entry = res["products"]["channel-vault-export"]
    assert entry["ok"] is True
    assert "waitlist подтверждён" in entry["detail"]
    assert res["ok"] is True


def test_card_without_pay_button_is_fine(monkeypatch):
    """Карточка «скоро, без цены» — roadmap, а не поломка."""
    _patch(monkeypatch, "<h1>Channel Vault</h1><p>Не продаётся</p>", offer=True)
    entry = pw.check_products()["products"]["channel-vault-export"]
    assert entry["ok"] is True


def test_pay_button_for_unbuilt_product_is_reported(monkeypatch):
    _patch(monkeypatch, "<h1>Channel Vault</h1><p>Не продаётся</p>", offer=True)
    buyer = '<a href="https://nidhipati.ailegal.legal/pay/card?product=channel-vault-export">buy</a>'
    monkeypatch.setattr(pw, "fetch", lambda url, timeout=15: (
        (200, "<h1>Channel Vault</h1><p>Не продаётся</p>") if "nidhipati" in url else (200, buyer)))
    entry = pw.check_products()["products"]["channel-vault-export"]
    assert entry["ok"] is False
    assert "кнопка оплаты" in entry["detail"]


def test_cashier_selling_unbuilt_product_is_failure(monkeypatch):
    _patch(monkeypatch, "<h1>Channel Vault</h1><p>Оплатить 19 USD</p>", offer=False)
    entry = pw.check_products()["products"]["channel-vault-export"]
    assert entry["ok"] is False
    assert "касса принимает оплату" in entry["detail"]
