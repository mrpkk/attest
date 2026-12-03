"""Мониторинг продуктов: падение одной ссылки видно, алерт один на проход."""
from __future__ import annotations

import importlib.util
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("mp", BASE / "scripts" / "monitor_products.py")
mp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mp)


def test_all_ok_when_every_url_200():
    res = mp.run("http://a", "http://n", fetch=lambda url, timeout=8: (200, ""))
    assert res["ok"] and res["down"] == 0 and res["checked"] == len(mp.PRODUCTS)


def test_one_failure_is_reported_with_name():
    def fetch(url, timeout=8):
        return (404, "http_404") if "sheet-doctor" in url else (200, "")
    res = mp.run("http://a", "http://n", fetch=fetch)
    assert not res["ok"] and res["down"] == 1
    bad = [r for r in res["rows"] if not r["ok"]][0]
    assert bad["name"] == "Sheet Doctor" and bad["code"] == 404


def test_network_error_is_down_not_crash():
    res = mp.run("http://a", "http://n", fetch=lambda url, timeout=8: (0, "TimeoutError"))
    assert res["down"] == len(mp.PRODUCTS)


def test_products_cover_four_named_offers():
    names = [n for n, _ in mp.PRODUCTS]
    for offer in ("Site Guard", "Sheet Doctor", "Doc Answer Box", "Founding audit"):
        assert offer in names


def test_every_watchdog_product_is_monitored_or_explicitly_excluded():
    """Продукт не должен выпасть из мониторинга молча: либо следим, либо помечаем причину."""
    import importlib.util

    root = BASE
    spec = importlib.util.spec_from_file_location("watchdog", root / "scripts" / "products_watchdog.py")
    wd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wd)

    monitored_products = {tpl.split("product=")[1] for name, tpl in mp.PRODUCTS if "product=" in tpl}
    # Не построен (следим страницей) + SKU, которые проверяет новый сторож `products_watchdog.py`
    # (29.11.2026: единый монитор вместо двух разных списков).
    excluded = {"channel-vault-export", "agent-spend-audit-founding",
                "drift-kill-switch", "karta-report"}
    for slug, kind in wd.PRODUCTS.items():
        assert slug in monitored_products or slug in excluded, f"{slug} выпал из мониторинга"


def test_channel_vault_is_monitored_as_waitlist_not_as_a_sale():
    """03.12.2026: продукт снят с продажи. Требовать цену — значит держать монитор вечно красным."""
    names = [n for n, _ in mp.PRODUCTS]
    assert "Channel Vault (waitlist)" in names
    assert "Channel Vault" not in mp.EXPECTED_PRICE
    assert "Channel Vault (waitlist)" in mp.WAITLIST
