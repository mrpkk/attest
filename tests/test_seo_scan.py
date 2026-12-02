"""SEO страницы /scan и статьи «MCP server scan»: карта, llms.txt, заголовки, ref-метки.

03.12.2026: страницы и статья существовали, но никто не держал тестом связку «sitemap содержит нужные адреса»,
«title отвечает на запрос», «ref-метка не ломает страницу». Проверяем локальным сервером, без сети.
"""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service

KEY = "MCP server scan"


@pytest.fixture()
def site(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    def get(path: str) -> tuple[int, str]:
        with urllib.request.urlopen(f"{base}{path}", timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8", "ignore")
    yield get
    srv.shutdown()
    srv.server_close()


def test_sitemap_lists_the_scan_pages(site):
    code, xml = site("/sitemap.xml")
    assert code == 200 and "<urlset" in xml
    for path in ("/scan", "/free-scan", "/docs/scan", "/mcp-scan-guide"):
        assert f"<loc>{{BASE}}{path}</loc>".replace("{BASE}", "http://127.0.0.1") in xml or path in xml, path


def test_llms_txt_points_to_the_scan(site):
    code, text = site("/llms.txt")
    assert code == 200 and "scan" in text.lower()


def test_robots_does_not_block_the_scan(site):
    code, text = site("/robots.txt")
    assert code == 200
    assert not re.search(r"Disallow:\s*/scan", text), "robots закрывает /scan"


def test_article_targets_the_query(site):
    code, html = site("/mcp-scan-guide")
    assert code == 200
    title = re.search(r"<title>([^<]+)", html)
    assert title and KEY.lower() in title.group(1).lower(), "в title нет запроса «MCP server scan»"
    assert re.search(r"<h1[^>]*>[^<]{5,}", html), "нет h1"
    desc = re.search(r'<meta name="description" content="([^"]{60,})"', html)
    assert desc, "нет meta description"
    assert 100 <= len(desc.group(1)) <= 200, f"description {len(desc.group(1))} символов — вне 100–200"
    assert re.search(r'<link rel="canonical" href="[^"]*/mcp-scan-guide[^"]*"', html), "canonical не на себя"


def test_scan_page_has_description_for_the_query(site):
    code, html = site("/scan")
    assert code == 200
    desc = re.search(r'<meta name="description" content="([^"]{60,})"', html)
    # Формулировка может быть «Scan any MCP server…» — важно, что запрос узнаётся, а не дословно совпадает.
    assert desc and "mcp server" in desc.group(1).lower()


def test_ref_mark_does_not_break_pages(site):
    for path in ("/scan?ref=sitemap", "/mcp-scan-guide?ref=sitemap", "/docs/scan?ref=sitemap"):
        code, html = site(path)
        assert code == 200 and html
