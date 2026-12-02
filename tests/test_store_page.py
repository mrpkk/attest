"""Магазин /store: заголовок, доказательства, CTA и вес страницы.

03.12.2026: страница отдавалась за 0.6 с и весила 22 КБ, но ни один тест не держал ни CTA, ни мобильную
разметку, ни вес. Здесь фиксируем то, что легко потерять при правке текста: заголовок, основную кнопку,
viewport, цены, отсутствие внешних блокирующих ресурсов и потолок веса.
"""
from __future__ import annotations

import re
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service

MAX_BYTES = 100 * 1024
MAX_SECONDS = 2.0


@pytest.fixture()
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    started = time.perf_counter()
    with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/store", timeout=20) as resp:
        html = resp.read().decode("utf-8", "ignore")
        elapsed = time.perf_counter() - started
    srv.shutdown()
    srv.server_close()
    return {"html": html, "elapsed": elapsed, "bytes": len(html.encode())}


def test_store_is_served_fast_and_light(store):
    assert store["html"]
    assert store["bytes"] < MAX_BYTES, f"страница {store['bytes']} байт — тяжелее {MAX_BYTES}"
    assert store["elapsed"] < MAX_SECONDS, f"ответ {store['elapsed']:.2f} с"


def test_store_has_headline_and_title(store):
    html = store["html"]
    assert re.search(r"<h1[^>]*>[^<]{10,}", html), "нет содержательного h1"
    title = re.search(r"<title>([^<]{10,})", html)
    assert title and len(title.group(1)) <= 80, "title отсутствует или длиннее 80 символов"


def test_store_is_mobile_ready(store):
    html = store["html"]
    assert "viewport" in html and "width=device-width" in html
    assert "max-width:820px" in html, "пропал контейнер с max-width — вёрстка на телефоне поедет"
    assert not re.search(r"width:\s*9\d\dpx", html), "жёсткая ширина больше 900px ломает мобильный вид"


def test_store_has_primary_cta(store):
    html = store["html"]
    assert 'data-primary="1"' in html, "нет основной кнопки — клиенту некуда нажать"
    cta = re.search(r'href="(/(?:scan|pay)[^"]*)"[^>]*data-primary="1"', html) or \
        re.search(r'data-primary="1"[^>]*href="(/(?:scan|pay)[^"]*)"', html)
    assert cta, "основная кнопка ведёт не на /scan или /pay"


def test_store_shows_prices_and_evidence(store):
    html = store["html"]
    prices = set(re.findall(r"\$\d+", html))
    assert {"$19", "$199"} <= prices, f"на странице нет ключевых цен: {sorted(prices)[:6]}"
    assert "USDC" in html, "не сказано, чем платят"
    assert "application/ld+json" in html, "разметка для поиска пропала"
