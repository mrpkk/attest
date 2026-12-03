"""Монитор продуктов: лист ожидания — не падение, а реальное падение обязано называть продукт.

03.12.2026: Channel Vault снят с продажи, но монитор требовал у него цену и форму оплаты. Итог — вечный
`down: true` с именем «Channel Vault», из-за которого сообщение о настоящем падении не отличить от шума.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("monitor_products_w", ROOT / "scripts" / "monitor_products.py")
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)

SELLABLE = ["Site Guard", "Sheet Doctor", "Doc Answer Box", "Founding audit"]
WAITLIST = "Channel Vault (waitlist)"


def test_four_sellable_products_are_monitored():
    names = [name for name, _ in M.PRODUCTS]
    for product in SELLABLE:
        assert product in names, f"{product} не проверяется"


def test_waitlist_product_is_marked_and_not_held_to_a_price():
    assert WAITLIST in M.WAITLIST
    assert WAITLIST not in M.EXPECTED_PRICE
    page = "<html>Join the waitlist — the exporter is being finished.</html>"
    assert M.content_problems(WAITLIST, page) == []


def test_waitlist_page_without_waitlist_wording_is_a_problem():
    problems = M.content_problems(WAITLIST, "<html>Buy now for $19</html>")
    assert problems and "листа ожидания" in problems[0]


def test_sellable_page_without_its_price_is_a_failure():
    assert M.content_problems("Site Guard", "<html>Pay by card</html>")
    assert M.content_problems("Site Guard", "<html>Pay by card · 49 USD</html>") == []


def test_alert_names_every_failing_product(monkeypatch):
    res = {"ok": False, "rows": [
        {"name": "Sheet Doctor", "url": "u1", "code": 0, "ok": False, "error": "URLError"},
        {"name": "Site Guard", "url": "u2", "code": 500, "ok": False, "error": "http_500"},
        {"name": "Doc Answer Box", "url": "u3", "code": 200, "ok": True, "error": ""},
    ]}
    sent: list[str] = []
    import attest.alerts as A
    # monkeypatch, а не присваивание: иначе подмена живёт до конца сессии и валит чужие тесты.
    monkeypatch.setattr(A, "post",
                        lambda text, url=None, timeout=10, attempts=2, retry_delay=2.0: (sent.append(text) or True, ""))
    out = M.alert([r for r in res["rows"] if not r["ok"]])
    assert out["sent"] is True and sent
    assert "Sheet Doctor" in sent[0] and "Site Guard" in sent[0]
    assert "Doc Answer Box" not in sent[0]


def test_dead_monitor_is_reported_not_silent():
    """«Всё ок» и «сторож не ходит» не должны выглядеть одинаково."""
    now = 1_800_000_000.0
    assert M.stale_problem({}, now=now).startswith("монитор ещё ни разу")
    assert "не запускался" in M.stale_problem({"last_attempt_at": now - 8 * 3600}, now=now)
    assert M.stale_problem({"last_attempt_at": now - 60}, now=now) == ""
