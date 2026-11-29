"""Двусторонняя перелинковка «скан ↔ статья» и коммерческий путь из статьи.

29.11.2026: статья вела на /scan, но /scan не вёл на статью — читатель, который не понял результат,
не мог найти объяснение; в статье не было ссылки на /store.
"""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service
from attest.scan_article import scan_article_page
from attest.scan import scan_page


def test_article_links_to_scan_docs_plans_and_store():
    html = scan_article_page()
    for target in ("/scan?ref=article-mcp-scan", "/docs/scan?ref=article-mcp-scan",
                   "/plans?ref=article-mcp-scan", "/store?ref=article-mcp-scan"):
        assert target in html, target


def test_scan_links_back_to_the_guide():
    html = scan_page()
    assert "/mcp-scan-guide?ref=scan-page" in html


def test_guide_keeps_its_ref_on_scan_links():
    """Перелинковка не должна затирать источник: ref остаётся article-mcp-scan."""
    links = re.findall('href="(/scan\\?[^"]+)"', scan_article_page())
    assert links and all("ref=article-mcp-scan" in link for link in links)


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_sitemap_and_llms_name_the_guide(base):
    sitemap = urllib.request.urlopen(f"{base}/sitemap.xml", timeout=15).read().decode()
    llms = urllib.request.urlopen(f"{base}/llms.txt", timeout=15).read().decode()
    assert "/mcp-scan-guide</loc>" in sitemap
    assert "mcp-scan-guide" in llms
