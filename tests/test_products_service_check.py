"""Продукт — это не только страница оплаты: проверяется и сервис.

30.11.2026: для drift, KARTA, Doc Answer Box и founding-аудита сторож проверял только кассу — то есть
«деньги берём», но не «продукт работает». Теперь у каждого SKU со своим сервисом есть /health.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pw3", ROOT / "scripts" / "products_watchdog.py")
pw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pw)


def test_service_check_covers_products_with_own_service():
    for slug in ("drift-kill-switch", "karta-report", "doc-answer-box"):
        assert slug in pw.SERVICE_CHECK, slug


def test_dead_service_makes_product_broken(monkeypatch):
    def fake_fetch(url, timeout=15):
        if url in pw.SERVICE_CHECK.values():
            return 502, ""
        return 200, "audit sheet karta drift"

    monkeypatch.setattr(pw, "fetch", fake_fetch)
    monkeypatch.setattr(pw, "OFFER_PAGES", ())
    monkeypatch.setattr(pw, "PRODUCTS", {"drift-kill-switch": "pay_only"})
    monkeypatch.setattr(pw, "CASHIER_MARK", {"drift-kill-switch": "drift"})
    monkeypatch.setattr(pw, "offer_surface", lambda slug, pages: (True, ""))
    res = pw.check_products()
    entry = res["products"]["drift-kill-switch"]
    assert entry["ok"] is False
    assert "сервис не отвечает" in entry["detail"]


def test_live_service_keeps_product_green(monkeypatch):
    def fake_fetch(url, timeout=15):
        return 200, "drift audit karta sheet"

    monkeypatch.setattr(pw, "fetch", fake_fetch)
    monkeypatch.setattr(pw, "OFFER_PAGES", ())
    monkeypatch.setattr(pw, "PRODUCTS", {"drift-kill-switch": "pay_only"})
    monkeypatch.setattr(pw, "CASHIER_MARK", {"drift-kill-switch": "drift"})
    monkeypatch.setattr(pw, "offer_surface", lambda slug, pages: (True, ""))
    entry = pw.check_products()["products"]["drift-kill-switch"]
    assert entry["ok"] is True and "сервис 200" in entry["detail"]
