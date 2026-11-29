"""На витрине не должно быть ссылок, которые CDN ломает.

30.11.2026: кнопка «Join waitlist» на /store вела на `mailto:…`, Cloudflare заменял адрес на
«[email protected]», и ссылка становилась мёртвой (`/cdn-cgi/l/email-protection` → 404).
"""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_store_has_no_mailto_that_cdn_rewrites(base):
    page = urllib.request.urlopen(f"{base}/store", timeout=20).read().decode()
    assert "mailto:" not in page, "mailto на витрине CDN превращает в мёртвую ссылку"
    assert "email-protection" not in page


def test_waitlist_link_points_to_a_live_page(base):
    page = urllib.request.urlopen(f"{base}/store", timeout=20).read().decode()
    links = set(re.findall(r'href="(/contact[^"]*)"', page))
    assert links, "у waitlist должна быть живая ссылка"
    for link in links:
        assert urllib.request.urlopen(f"{base}{link}", timeout=15).status == 200


def test_contact_page_spells_the_address_so_it_survives(base):
    page = urllib.request.urlopen(f"{base}/contact", timeout=15).read().decode()
    assert "[at]" in page, "адрес должен пережить маскировку CDN"
    assert "email-protection" not in page
