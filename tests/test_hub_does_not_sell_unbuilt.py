"""Хаб не должен вести в кассу продукта, которого нет.

29.11.2026: /hub продавал Channel Vault за $19, а касса отвечала 409 not_available —
покупатель видел цену и получал отказ.
"""
from __future__ import annotations

from attest.hub_page import hub_page


def test_hub_has_no_checkout_link_for_unbuilt_product():
    html = hub_page()
    assert "product=channel-vault-export" not in html
    assert "Channel Vault" in html


def test_hub_offers_waitlist_instead():
    """30.11.2026: mailto заменён на /contact — CDN превращал адрес в мёртвую ссылку."""
    html = hub_page()
    assert "/contact?topic=waitlist" in html
    assert "скоро" in html


def test_hub_keeps_live_products_buyable():
    html = hub_page()
    for slug in ("site-guard-year", "doc-answer-box", "sheet-doctor"):
        assert f"product={slug}" in html, slug
