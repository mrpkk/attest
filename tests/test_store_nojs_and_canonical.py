"""Витрина /store не должна зависеть от JavaScript и не должна плодить дубли в индексе.

03.12.2026: `.reveal{opacity:0}` прятал шаги «Scan → See → Fix» всегда, а показывал их только
IntersectionObserver. Без JS (корпоративный прокси, webview Telegram, отключённые скрипты) блок
оставался невидимым — посетитель видел пустое место вместо объяснения. Плюс девять CTA ведут на
`/store?ref=…`, и каждый вариант индексировался как отдельная страница.
"""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

from attest.service import AttestHandler
from attest.store_page import store_page


def test_content_is_visible_without_javascript():
    page = store_page()
    # Скрытие допустимо только под html.js: без класса контент остаётся видимым.
    ungated = page.replace("html.js .reveal{opacity:0", "")
    assert ".reveal{opacity:0" not in ungated, "правило прячет контент без привязки к html.js"
    assert "html.js .reveal{" in page
    assert 'classList.add("js")' in page, "класс js должен ставиться до отрисовки, в head"


def test_exactly_one_canonical_and_one_og_url():
    """03.12.2026: я дописал canonical «на всякий случай», не проверив, что он уже есть, — стало два."""
    page = store_page()
    assert page.count('rel="canonical"') == 1
    assert page.count('property="og:url"') == 1
    assert '<link rel="canonical" href="https://attest.rta.lat/store">' in page


def test_store_served_200_html():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}/store?ref=test"
        with urllib.request.urlopen(url, timeout=15) as r:
            body = r.read().decode("utf-8")
            assert r.status == 200
            assert r.headers["Content-Type"].startswith("text/html")
            assert r.headers.get("Cache-Control", "").startswith("public")
        assert "Your agent moves money" in body and "canonical" in body
    finally:
        srv.shutdown()
        srv.server_close()
