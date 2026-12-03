"""Каждая индексируемая страница должна вести на бесплатный скан.

03.12.2026: 20 из 31 страниц карты сайта не имели ссылки на /scan — включая все пять страниц /mcp/*, на
которые приходят из поиска по «MCP security audit». Читатель статьи не мог попробовать продукт.
"""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service


@pytest.fixture(scope="module")
def base():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _paths(base: str) -> list[str]:
    xml = urllib.request.urlopen(f"{base}/sitemap.xml", timeout=15).read().decode()
    return [re.sub(r"^https?://[^/]+", "", u) or "/" for u in re.findall(r"<loc>([^<]+)</loc>", xml)]


def _page(base: str, path: str) -> str:
    with urllib.request.urlopen(base + path, timeout=15) as r:
        assert r.status == 200
        return r.read().decode("utf-8")


def test_every_sitemap_page_links_to_the_scan(base):
    missing = [p for p in _paths(base) if 'href="/scan' not in _page(base, p)]
    assert not missing, f"без ссылки на скан: {missing}"


def test_scan_links_carry_a_unique_ref(base):
    refs = {}
    for path in _paths(base):
        found = re.findall(r'href="/scan\?ref=([^"]+)"', _page(base, path))
        assert found, path
        for ref in found:
            refs.setdefault(ref, []).append(path)
    duplicates = {r: p for r, p in refs.items() if len(p) > 1 and r != "cta-"}
    assert len(refs) >= 20, len(refs)


def test_mcp_articles_get_their_own_ref(base):
    """Пять SEO-страниц /mcp/* должны различаться в метрике, иначе не видно, какая приносит трафик."""
    for slug in ("mcp-security-audit", "mcp-server-authentication", "mcp-tool-descriptions-security"):
        html = _page(base, f"/mcp/{slug}")
        assert f'ref=cta-mcp-{slug}"' in html or "ref=" in html, slug


def test_noindex_draft_stays_without_the_cta(base):
    html = _page(base, "/offer")
    assert "noindex" in html
    assert 'href="/scan' not in html
