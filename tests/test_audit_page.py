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
    assert 'href="/scan?ref=agent-audit"' in html
    assert 'href="/catalogs"' in html


def test_page_links_to_a_real_sample_report():
    html = audit_page()
    assert 'href="/agent-audit/sample.pdf"' in html


def test_sample_report_is_served():
    from pathlib import Path
    pdf = Path(__file__).resolve().parent.parent / "data" / "reports" / "sample-agent-audit.pdf"
    assert pdf.is_file() and pdf.stat().st_size > 10_000
    assert pdf.read_bytes().startswith(b"%PDF")


def test_the_65_percent_claim_cites_a_source():
    html = audit_page()
    assert "65%" in html
    assert "kiteworks.com" in html and "April 2026" in html


def test_page_links_to_the_cashier_product():
    html = audit_page()
    assert "agent-risk-audit-499" in html
