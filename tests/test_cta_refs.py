"""Каждая кнопка «скан» несёт ref-метку: иначе воронка видит «direct» и не знает, что работает.

29.11.2026: CTA на /store и на лендинге вели на голый `/scan`, хотя llms.txt и README уже были
помечены. Это ломает ответ на вопрос «откуда пришли те, кто сканирует».
"""
from __future__ import annotations

import re

from attest.hub_page import hub_page
from attest.store_page import store_page

PAGES = {
    "store": store_page(),
    "hub": hub_page(),
}


def test_no_bare_scan_links_on_money_pages():
    for name, html in PAGES.items():
        bare = re.findall(r'href="/scan"', html)
        assert not bare, f"{name}: {len(bare)} кнопок ведут на /scan без ref"


def test_every_scan_link_has_a_ref_value():
    for name, html in PAGES.items():
        for href in re.findall(r'href="([^"]*\/scan[^"]*)"', html):
            if href.rstrip("/") == "/scan":
                continue
            assert "ref=" in href, f"{name}: {href} без ref"


def test_sitemap_and_llms_still_name_the_free_entry():
    """Ссылка на скан не должна выпасть из машиночитаемых входов при правках страниц."""
    import urllib.request

    for path, needle in (("/sitemap.xml", "/scan"), ("/llms.txt", "?ref=llms")):
        try:
            body = urllib.request.urlopen(f"http://127.0.0.1:8185{path}", timeout=10).read().decode()
        except Exception:
            import pytest
            pytest.skip("локальный сервис не запущен")
        assert needle in body, f"{path}: нет {needle}"
