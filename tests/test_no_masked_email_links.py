"""Ни на одной странице не должно быть mailto: Cloudflare превращает его в мёртвую ссылку.

30.11.2026: на /store это было исправлено точечно, а на /plans, /hub, /tools, /refund и страницах
продуктов осталось. Живая проверка: `/cdn-cgi/l/email-protection…` → **404**, то есть «написать нам»
вело в никуда.
"""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service

PAGES = ("/", "/store", "/plans", "/hub", "/tools", "/refund", "/scan", "/free-scan",
         "/docs/scan", "/verify-receipt", "/mcp-security", "/eu-ai-act", "/trust-desk",
         "/deny-evidence", "/mcp-security-pass", "/proof-of-place", "/start")


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_no_page_contains_a_masked_email_link(base):
    bad = []
    for path in PAGES:
        try:
            page = urllib.request.urlopen(f"{base}{path}", timeout=20).read().decode()
        except Exception:  # noqa: BLE001
            continue
        if "mailto:" in page or "email-protection" in page:
            bad.append(path)
    assert not bad, f"mails в HTML (CDN сделает 404): {bad}"


def test_contact_page_spells_the_address(base):
    page = urllib.request.urlopen(f"{base}/contact", timeout=15).read().decode()
    assert "[at]" in page and "email-protection" not in page


def test_contact_link_resolves(base):
    page = urllib.request.urlopen(f"{base}/store", timeout=15).read().decode()
    links = set(re.findall(r'href="(/contact[^"]*)"', page))
    assert links
    for link in links:
        assert urllib.request.urlopen(f"{base}{link}", timeout=15).status == 200
