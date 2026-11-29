"""Витрина /store: мобильная вёрстка, CTA и бюджет веса.

29.11.2026: страница выглядела хорошо, но ничто не мешало следующей правке уронить мобильный
вид или оставить карточку без кнопки — это стоит денег ровно в момент покупки.
"""
from __future__ import annotations

import re

from attest.store_page import store_page

PAGE = store_page()


def test_mobile_viewport_and_breakpoint():
    assert 'name="viewport"' in PAGE and "width=device-width" in PAGE
    assert "@media (max-width:820px)" in PAGE, "нет мобильного брейкпоинта"


def test_every_card_has_price_and_cta():
    cards = re.findall(r'<article class="card".*?</article>', PAGE, re.S)
    assert len(cards) >= 6, f"карточек {len(cards)} — витрина потеряла товары"
    for card in cards:
        assert 'class="price"' in card, "карточка без цены"
        assert re.search(r'<a class="btn[^"]*" href="[^"]+"', card), "карточка без кнопки"


def test_no_dead_or_placeholder_links():
    hrefs = re.findall(r'href="([^"]*)"', PAGE)
    ids = set(re.findall(r'id="([^"]+)"', PAGE))
    assert hrefs
    for href in hrefs:
        assert href != "#", "пустая ссылка"
        if href.startswith("#"):
            assert href[1:] in ids, f"якорь без цели: {href}"
            continue
        assert href.startswith(("https://", "/", "mailto:")), f"непонятная ссылка: {href}"


def test_primary_cta_is_present_more_than_once():
    assert len(re.findall(r'href="/scan(?:\?ref=store)?"', PAGE)) >= 2, "главный CTA виден только в одном месте"
    assert 'href="/plans"' in PAGE, "нет ссылки на тарифы"


def test_page_weight_budget():
    """Лёгкая страница — часть скорости: никаких внешних шрифтов и фреймворков."""
    assert len(PAGE.encode()) < 60_000, f"страница потяжелела: {len(PAGE.encode())} Б"
    assert "fonts.googleapis" not in PAGE and "fonts.gstatic" not in PAGE
    assert not re.search(r'<script[^>]+src="https?://', PAGE), "внешний скрипт — лишний запрос"


def test_long_code_samples_wrap_on_mobile():
    """29.11.2026: curl-команда в <code> растягивала макет до 477px на экране 390 — страница уезжала вбок."""
    assert "overflow-wrap:anywhere" in PAGE
    assert "white-space:pre-wrap" in PAGE, "pre без переноса снова даст горизонтальный скролл"


def test_trust_links_and_uptime_are_on_the_page():
    """29.11.2026: перед оплатой нужны возврат, приватность, оферта и пример — одной строкой."""
    for href in ('/refund', '/privacy', '/offer', '/docs/scan/sample.csv?ref=store', '/docs/api'):
        assert f'href="{href}"' in PAGE, href
    assert "automated checks in the repository" in PAGE
    assert "up " in PAGE, "нет строки uptime"
