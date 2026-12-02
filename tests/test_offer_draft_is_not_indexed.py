"""Оферта-черновик не должна попадать в индекс и в карту сайта.

03.12.2026: на живой странице стоит баннер «Черновик: не заполнено — город, контакт. Страница не индексируется
и не годится для модерации эквайринга». Это честное состояние, но его нельзя потерять при правке: черновик,
который вдруг начал индексироваться, — это публичная оферта с прочерками вместо реквизитов.
"""
from __future__ import annotations

import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service


@pytest.fixture()
def site(tmp_path):
    old = service.STATE_PATH
    service.STATE_PATH = tmp_path / "m.json"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def get(path: str) -> str:
        with urllib.request.urlopen(f"{base}{path}", timeout=20) as resp:
            return resp.read().decode("utf-8", "ignore")

    yield get
    srv.shutdown()
    srv.server_close()
    service.STATE_PATH = old


def test_draft_offer_is_noindex(site):
    html = site("/offer")
    if "Черновик" not in html:
        pytest.skip("оферта уже заполнена — правило про черновик не применяется")
    assert "noindex" in html.lower(), "черновик оферты обязан быть noindex"


def test_draft_offer_is_absent_from_sitemap(site):
    html = site("/offer")
    if "Черновик" not in html:
        pytest.skip("оферта заполнена")
    sitemap = site("/sitemap.xml")
    assert "/offer<" not in sitemap and "/offer\"" not in sitemap, "черновик не должен быть в карте сайта"
