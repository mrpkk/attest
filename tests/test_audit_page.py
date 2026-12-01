"""Страница услуги AI Agent Risk Audit: есть маршрут, цена и честные ограничения."""
from attest.audit_page import audit_page


def test_page_has_offer_and_price():
    html = audit_page()
    assert "$499" in html
    assert "AI Agent Risk Audit" in html
    assert "five working days" in html


def test_page_has_honest_limits():
    html = audit_page()
    assert "not a penetration test or a legal opinion" in html
    assert "says so instead of guessing" in html


def test_page_links_to_free_scan():
    html = audit_page()
    assert 'href="/scan"' in html
    assert 'href="/catalogs"' in html
